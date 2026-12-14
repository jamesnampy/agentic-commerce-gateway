"""Acquirer gateway — abstract merchant-facing API (mounted under /gateway).

  POST /v1/payments/authorize          verify AP2 → network adapter → signed Payment Receipt
  GET  /v1/payments/{payment_id}
  GET  /v1/evidence/{transaction_id}   dispute / recon evidence (merchant-scoped)
"""
from __future__ import annotations

import time
import uuid
from typing import Optional

from fastapi import FastAPI, Header, Request
from fastapi.responses import JSONResponse

from .. import faults, trace
from ..crypto import jws
from ..crypto.jcs import canonicalize
from ..errors import VerificationError
from ..world import GATEWAY_ID, GATEWAY_KEY
from .adapters.base import AuthRequest, NetworkAdapter
from .adapters.iso8583 import Iso8583Adapter
from .ap2_verify import verify_authorization
from .boarding import lookup
from .evidence import STORE

app = FastAPI(title="Acquirer Gateway (sandbox)")
adapter: NetworkAdapter = Iso8583Adapter()


def _merchant(authorization: Optional[str]):
    if not authorization or not authorization.startswith("Bearer "):
        return None
    return lookup(authorization[len("Bearer "):])


def _receipt(status: str, reference: str, payment_id: str, **extra) -> str:
    claims = {"status": status, "iss": GATEWAY_ID, "iat": int(time.time()),
              "reference": reference, "payment_id": payment_id}
    claims.update({k: v for k, v in extra.items() if v is not None})
    return jws.sign_compact(canonicalize(claims), GATEWAY_KEY, {"typ": "ap2-payment-receipt+jwt"})


@app.post("/v1/payments/authorize")
async def authorize(request: Request, authorization: Optional[str] = Header(None)):
    merchant = _merchant(authorization)
    if merchant is None:
        return JSONResponse(status_code=401, content={"status": "rejected",
                            "error": {"code": "unauthenticated", "message": "unknown merchant API key"}})
    body = await request.json()
    payment_id = f"pay_{uuid.uuid4().hex[:16]}"
    now = time.time() + int(faults.get("gateway.clock_offset", 0))

    try:
        v = verify_authorization(merchant, body, now, STORE)
    except VerificationError as e:
        return JSONResponse(status_code=422, content={
            "id": payment_id, "status": "rejected", "error": e.as_dict(),
            "checks": getattr(e, "checks", []),
        })

    if not STORE.reserve(v.transaction_id, payment_id, merchant.merchant_id):
        return JSONResponse(status_code=422, content={"id": payment_id, "status": "rejected", "error": {
            "code": "replay_detected", "message": "concurrent presentation of the same mandate"}})

    amt = v.mandate["payment_amount"]
    result = await adapter.authorize(AuthRequest(
        payment_id=payment_id, merchant=merchant, amount=amt["amount"], currency=amt["currency"],
        credential=v.credential, ap2_transaction_id=v.transaction_id,
        payment_mandate_hash=v.payment_mandate_hash, agent_provider_id=v.agent_provider_id,
    ))

    if result.approved:
        receipt = _receipt("Success", v.payment_mandate_hash, payment_id,
                           psp_confirmation_id=result.auth_code,
                           network_confirmation_id=result.network_transaction_id)
        status, http_status, error = "approved", 200, None
    else:
        error = {"code": f"issuer_declined_{result.response_code}",
                 "message": f"issuer declined (DE39={result.response_code}, {result.reason})"}
        receipt = _receipt("Error", v.payment_mandate_hash, payment_id,
                           error=error["code"], error_description=error["message"])
        status, http_status = "declined", 402

    STORE.complete(v.transaction_id, {
        "status": status,
        "merchant_reference": body.get("merchant_reference"),
        "mid": merchant.mid,
        "amount": amt,
        "payment_mandate": body["payment_token"]["payment_mandate"],
        "checkout_jwt": body["checkout_jwt"],
        "network": {"adapter": adapter.name, "request": {**result.wire_request,
                    "DE2": result.wire_request["DE2"][:6] + "******" + result.wire_request["DE2"][-4:]},
                    "response": result.wire_response},
        "payment_receipt": receipt,
    })
    trace.note("gateway", "evidence stored (mandate, checkout_jwt, 0100/0110, receipt)",
               {"transaction_id": v.transaction_id, "payment_id": payment_id})

    content = {
        "id": payment_id, "status": status,
        "amount": {"value": amt["amount"], "currency": amt["currency"]},
        "response_code": result.response_code, "auth_code": result.auth_code,
        "network_transaction_id": result.network_transaction_id,
        "ap2_transaction_id": v.transaction_id,
        "payment_receipt": receipt, "checks": v.checks,
    }
    if error:
        content["error"] = error
    return JSONResponse(status_code=http_status, content=content)


@app.get("/v1/payments/{payment_id}")
async def get_payment(payment_id: str, authorization: Optional[str] = Header(None)):
    merchant = _merchant(authorization)
    rec = STORE.by_payment(payment_id)
    if merchant is None or rec is None or rec.get("merchant_id") != merchant.merchant_id:
        return JSONResponse(status_code=404, content={"error": {"code": "not_found", "message": "unknown payment"}})
    return {"id": payment_id, "status": rec.get("status"), "amount": rec.get("amount"),
            "merchant_reference": rec.get("merchant_reference")}


@app.get("/v1/evidence/{transaction_id}")
async def get_evidence(transaction_id: str, authorization: Optional[str] = Header(None)):
    merchant = _merchant(authorization)
    rec = STORE.by_transaction(transaction_id)
    if merchant is None or rec is None or rec.get("merchant_id") != merchant.merchant_id:
        return JSONResponse(status_code=404, content={"error": {"code": "not_found", "message": "unknown transaction"}})
    return {"transaction_id": transaction_id, **rec}
