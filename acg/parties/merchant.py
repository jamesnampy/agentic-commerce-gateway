"""Merchant: a UCP business with the AP2 Mandates extension.

Endpoints (mounted under /merchant):
  GET  /.well-known/ucp                         business profile (capabilities, payment handler, keys)
  POST /ucp/v1/checkout-sessions                create checkout (signed with ap2.merchant_authorization)
  GET  /ucp/v1/checkout-sessions/{id}
  PUT  /ucp/v1/checkout-sessions/{id}           replace line items (re-signed)
  POST /ucp/v1/checkout-sessions/{id}/complete  verify Checkout Mandate -> authorize via acquirer gateway
"""
from __future__ import annotations

import re
import time
import uuid
from typing import Dict, List, Optional

from fastapi import FastAPI, Header, Request
from fastapi.responses import JSONResponse

from .. import faults, trace
from ..ap2.mandates import CHECKOUT_VCT, checkout_hash, verify_mandate
from ..crypto import jws
from ..crypto.jcs import canonicalize
from ..crypto.keys import KeyRing
from ..crypto.sdjwt import presentation_hash
from ..errors import VerificationError
from ..net import PREFIX, PartyClient, url
from ..world import (
    BASE_URL,
    MERCHANT_API_KEY,
    MERCHANT_IDENTITY,
    MERCHANT_KEY,
    UCP_VERSION,
    agent_provider_trust,
)

AP2_CAP = "dev.ucp.common.payment.ap2_mandate"
CHECKOUT_CAP = "dev.ucp.shopping.checkout"
SPEC = f"https://ucp.dev/{UCP_VERSION}"

CATALOG = {
    "racket_pro_98": {"title": "Pro Staff 98 Tennis Racket", "price": 24900},
    "balls_4pk": {"title": "Championship Tennis Balls (4-pack)", "price": 899},
    "string_poly": {"title": "Poly Tour String Set", "price": 1499},
}
TAX_BPS = 800  # 8.00%

SESSIONS: Dict[str, dict] = {}

app = FastAPI(title="Sandbox Merchant (UCP + AP2)")
http = PartyClient("merchant")


def business_profile() -> dict:
    return {
        "ucp": {
            "version": UCP_VERSION,
            "services": {
                "dev.ucp.shopping": [{
                    "version": UCP_VERSION,
                    "spec": f"{SPEC}/specification/overview/",
                    "transport": "rest",
                    "endpoint": url("merchant", "/ucp/v1"),
                    "schema": f"{SPEC}/services/shopping/rest.openapi.json",
                }]
            },
            "capabilities": {
                CHECKOUT_CAP: [{
                    "version": UCP_VERSION,
                    "spec": f"{SPEC}/specification/shopping/checkout",
                    "schema": f"{SPEC}/schemas/shopping/checkout.json",
                }],
                AP2_CAP: [{
                    "version": UCP_VERSION,
                    "spec": f"{SPEC}/specification/payment/extensions/ap2-mandates",
                    "schema": f"{SPEC}/schemas/common/payment_ap2_mandate.json",
                    "extends": CHECKOUT_CAP,
                    "config": {"vp_formats_supported": {"dc+sd-jwt": {}}},
                }],
            },
            "payment_handlers": {
                # Sandbox handler: the acquirer gateway accepts AP2 composite tokens
                # (Payment Mandate + credential-provider network token).
                "com.example.acquirer_gateway.ap2": [{
                    "id": "acg_ap2_1",
                    "version": UCP_VERSION,
                    "spec": "https://acquirer-gateway.example/specs/ap2-handler",
                    "schema": "https://acquirer-gateway.example/schemas/ap2-handler.json",
                    "available_instruments": [{"type": "card", "constraints": {"brands": ["visa", "mastercard"]}}],
                    "config": {"credential_types": ["ap2.payment_mandate+network_token"]},
                }]
            },
        },
        "keys": [MERCHANT_KEY.public_jwk()],
    }


def _error(status: int, code: str, message: str, extra: Optional[dict] = None) -> JSONResponse:
    body = {
        "ucp": {"version": UCP_VERSION, "status": "error"},
        "messages": [{"type": "error", "code": code, "content": message}],
        "error": {"code": code, "message": message},
    }
    if extra:
        body.update(extra)
    return JSONResponse(status_code=status, content=body)


async def _negotiate(ucp_agent: Optional[str]) -> List[str]:
    """Fetch the platform profile named in UCP-Agent and intersect capabilities."""
    ours = set(business_profile()["ucp"]["capabilities"])
    m = re.search(r'profile="([^"]+)"', ucp_agent or "")
    if not m:
        return [CHECKOUT_CAP]
    profile_url = m.group(1)
    if not profile_url.startswith(BASE_URL):
        raise VerificationError("invalid_profile", "sandbox only resolves in-process profiles")
    path = profile_url[len(BASE_URL):]
    party = next((p for p, pre in PREFIX.items() if path.startswith(pre + "/")), None)
    if party is None:
        raise VerificationError("invalid_profile", f"unknown profile host path {path}")
    resp = await http.call(party, "GET", path[len(PREFIX[party]):], label="GET platform profile (negotiation)")
    theirs = set(resp.json()["ucp"]["capabilities"])
    agreed = sorted(ours & theirs)
    trace.note("merchant", "capability intersection", {"negotiated": agreed})
    return agreed


def _price(line_items_in: List[dict]) -> dict:
    items, subtotal = [], 0
    for i, li in enumerate(line_items_in, start=1):
        item_id = li["item"]["id"]
        qty = int(li.get("quantity", 1))
        if item_id not in CATALOG or qty < 1:
            raise VerificationError("invalid_line_item", f"unknown item or quantity: {item_id}")
        price = CATALOG[item_id]["price"]
        amount = price * qty
        subtotal += amount
        items.append({
            "id": f"li_{i}",
            "item": {"id": item_id, "title": CATALOG[item_id]["title"], "price": price},
            "quantity": qty,
            "totals": [{"type": "subtotal", "amount": amount}, {"type": "total", "amount": amount}],
        })
    tax = (subtotal * TAX_BPS + 5000) // 10000
    return {"line_items": items, "totals": [
        {"type": "subtotal", "amount": subtotal},
        {"type": "tax", "amount": tax},
        {"type": "total", "amount": subtotal + tax},
    ]}


def _sign(checkout: dict) -> dict:
    """ap2.merchant_authorization = detached ES256 JWS over JCS(checkout minus ap2)."""
    payload = {k: v for k, v in checkout.items() if k != "ap2"}
    compact = jws.sign_compact(canonicalize(payload), MERCHANT_KEY)
    signed = dict(payload)
    signed["ap2"] = {"merchant_authorization": jws.detach(compact)}
    return signed


def _render(session: dict) -> dict:
    checkout = {
        "ucp": {"version": UCP_VERSION,
                "capabilities": {c: [{"version": UCP_VERSION}] for c in session["capabilities"]}},
        "id": session["id"],
        "status": session["status"],
        "currency": "USD",
        **session["priced"],
        "links": [{"type": "terms_of_service", "url": f"{MERCHANT_IDENTITY['website']}/terms"}],
        # Sandbox extension (not in the UCP 2026-08-25 checkout schema): the payee identity the
        # agent puts in the Payment Mandate. It is inside the signed payload, so it is merchant-attested.
        "merchant": MERCHANT_IDENTITY,
    }
    if session.get("order"):
        checkout["order"] = session["order"]
    if AP2_CAP in session["capabilities"]:
        return _sign(checkout)
    return checkout


def _total(session: dict) -> int:
    return next(t["amount"] for t in session["priced"]["totals"] if t["type"] == "total")


@app.get("/.well-known/ucp")
async def well_known():
    return business_profile()


@app.post("/ucp/v1/checkout-sessions", status_code=201)
async def create_checkout(request: Request, ucp_agent: Optional[str] = Header(None, alias="UCP-Agent")):
    body = await request.json()
    try:
        caps = await _negotiate(ucp_agent)
        priced = _price(body.get("line_items", []))
    except VerificationError as e:
        return _error(400, e.code, e.message)
    sid = f"chk_{uuid.uuid4().hex[:12]}"
    SESSIONS[sid] = {"id": sid, "status": "ready_for_complete", "capabilities": caps, "priced": priced}
    return _render(SESSIONS[sid])


@app.get("/ucp/v1/checkout-sessions/{sid}")
async def get_checkout(sid: str):
    if sid not in SESSIONS:
        return _error(404, "not_found", "unknown checkout session")
    return _render(SESSIONS[sid])


@app.put("/ucp/v1/checkout-sessions/{sid}")
async def update_checkout(sid: str, request: Request):
    session = SESSIONS.get(sid)
    if not session:
        return _error(404, "not_found", "unknown checkout session")
    if session["status"] != "ready_for_complete":
        return _error(409, "checkout_not_modifiable", f"status is {session['status']}")
    try:
        session["priced"] = _price((await request.json()).get("line_items", []))
    except VerificationError as e:
        return _error(400, e.code, e.message)
    return _render(session)


def _checkout_receipt(status: str, mandate: str, order_id: Optional[str] = None,
                      error: Optional[VerificationError] = None) -> str:
    claims = {"status": status, "iss": MERCHANT_IDENTITY["website"], "iat": int(time.time()),
              "reference": presentation_hash(mandate)}
    if order_id:
        claims["order_id"] = order_id
    if error:
        claims["error"], claims["error_description"] = error.code, error.message
    return jws.sign_compact(canonicalize(claims), MERCHANT_KEY, {"typ": "ap2-checkout-receipt+jwt"})


def _verify_checkout_mandate(session: dict, mandate_sdjwt: str) -> str:
    """AP2 'Merchant' verification rules + UCP checks. Returns the verified checkout_jwt."""
    def on_check(name, ok, detail, code):
        trace.check("merchant", f"checkout mandate: {name}", ok, detail, code)

    mandate = verify_mandate(mandate_sdjwt, agent_provider_trust(), CHECKOUT_VCT, time.time(), on_check)
    checkout_jwt = mandate.get("checkout_jwt", "")

    if mandate.get("checkout_hash") != checkout_hash(checkout_jwt):
        trace.check("merchant", "checkout_hash == sha256(checkout_jwt)", False, code="mandate_scope_mismatch")
        raise VerificationError("mandate_scope_mismatch", "checkout_hash does not match checkout_jwt")
    trace.check("merchant", "checkout_hash == sha256(checkout_jwt)", True)

    try:
        _, payload = jws.verify_compact(checkout_jwt, KeyRing([MERCHANT_KEY.public_jwk()]))
    except jws.JWSError as e:
        trace.check("merchant", "checkout_jwt carries our own signature", False, str(e),
                    "merchant_authorization_invalid")
        raise VerificationError("merchant_authorization_invalid", f"checkout_jwt: {e}") from None
    trace.check("merchant", "checkout_jwt carries our own signature", True)

    current = {k: v for k, v in _render(session).items() if k != "ap2"}
    if payload != canonicalize(current):
        trace.check("merchant", "approved terms == current session (id, totals, line items)", False,
                    code="mandate_scope_mismatch")
        raise VerificationError("mandate_scope_mismatch", "approved checkout differs from current session state")
    trace.check("merchant", "approved terms == current session (id, totals, line items)", True)
    return checkout_jwt


@app.post("/ucp/v1/checkout-sessions/{sid}/complete")
async def complete_checkout(sid: str, request: Request):
    session = SESSIONS.get(sid)
    if not session:
        return _error(404, "not_found", "unknown checkout session")
    if session["status"] != "ready_for_complete":
        return _error(409, "checkout_not_ready", f"status is {session['status']}")
    body = await request.json()
    mandate_sdjwt = (body.get("ap2") or {}).get("checkout_mandate")

    if AP2_CAP in session["capabilities"] and not mandate_sdjwt:
        trace.check("merchant", "checkout mandate present (AP2 negotiated → session locked)", False,
                    code="mandate_required")
        return _error(400, "mandate_required", "AP2 was negotiated; ap2.checkout_mandate is required")

    try:
        checkout_jwt = _verify_checkout_mandate(session, mandate_sdjwt)
    except VerificationError as e:
        return _error(400, e.code, e.message,
                      {"ap2": {"checkout_receipt": _checkout_receipt("Error", mandate_sdjwt, error=e)}})

    instruments = (body.get("payment") or {}).get("instruments") or []
    selected = next((i for i in instruments if i.get("selected", True)), None)
    token = ((selected or {}).get("credential") or {}).get("token")
    if not token:
        return _error(400, "missing_payment_credential", "no payment instrument credential supplied")

    amount = _total(session) + int(faults.get("merchant.auth_amount_delta", 0))
    session["status"] = "complete_in_progress"
    resp = await http.call("gateway", "POST", "/v1/payments/authorize", label="authorize payment", headers={
        "Authorization": f"Bearer {MERCHANT_API_KEY}",
        "Idempotency-Key": f"{sid}:1",
    }, json={
        "merchant_reference": sid,
        "amount": {"value": amount, "currency": "USD"},
        "checkout_jwt": checkout_jwt,
        "payment_token": token,
    })
    result = resp.json()

    if result.get("status") != "approved":
        session["status"] = "ready_for_complete"
        err = result.get("error") or {"code": "payment_declined", "message": "payment not approved"}
        v = VerificationError(err["code"], err["message"])
        return _error(402, err["code"], err["message"], {"ap2": {
            "checkout_receipt": _checkout_receipt("Error", mandate_sdjwt, error=v),
            "payment_receipt": result.get("payment_receipt"),
        }})

    order_id = f"ord_{uuid.uuid4().hex[:10]}"
    session["status"] = "completed"
    session["order"] = {"id": order_id, "payment_id": result["id"]}
    checkout = _render(session)
    checkout["ap2"]["checkout_receipt"] = _checkout_receipt("Success", mandate_sdjwt, order_id=order_id)
    checkout["ap2"]["payment_receipt"] = result["payment_receipt"]
    return checkout
