"""Shopping Agent + Trusted Agent Provider (AP2 roles: SA, Trusted Surface, mandate signer).

The agent (LLM side, untrusted) never touches the provider's signing key. It hands
mandate *content* to the Trusted Surface, which shows it to the user and, on
approval, has the provider backend sign it (AP2 'Trusted Agent Provider' model).
"""
from __future__ import annotations

import time
import uuid
from dataclasses import dataclass
from typing import Callable, List, Optional

from fastapi import FastAPI

from .. import trace
from ..ap2.mandates import build_checkout_mandate, build_payment_mandate, checkout_hash
from ..crypto import jws, sdjwt
from ..crypto.jcs import canonicalize
from ..crypto.keys import KeyRing, SigningKey
from ..errors import VerificationError
from ..net import PartyClient, url
from ..world import AGENT_PROVIDER_ID, AGENT_PROVIDER_KEY, MANDATE_TTL_SECONDS, UCP_VERSION

AP2_CAP = "dev.ucp.common.payment.ap2_mandate"
CHECKOUT_CAP = "dev.ucp.shopping.checkout"

app = FastAPI(title="Agent Provider (platform profile)")


@app.get("/.well-known/ucp")
async def platform_profile():
    spec = f"https://ucp.dev/{UCP_VERSION}"
    return {
        "ucp": {
            "version": UCP_VERSION,
            "services": {"dev.ucp.shopping": [{
                "version": UCP_VERSION, "spec": f"{spec}/specification/overview/",
                "transport": "rest", "endpoint": url("agent", "/ucp/v1"),
            }]},
            "capabilities": {
                CHECKOUT_CAP: [{"version": UCP_VERSION}],
                AP2_CAP: [{"version": UCP_VERSION, "extends": CHECKOUT_CAP,
                           "config": {"vp_formats_supported": {"dc+sd-jwt": {}}}}],
            },
            "payment_handlers": {},
        },
        # Trusted platform provider model: the provider's mandate-signing key.
        "keys": [AGENT_PROVIDER_KEY.public_jwk()],
    }


PROFILE_URL = url("agent", "/.well-known/ucp")


@dataclass
class Mandates:
    checkout_mandate: str
    payment_mandate: str
    transaction_id: str


class TrustedSurface:
    """Deterministic, non-agentic UI. `user` decides on the exact content shown."""

    def __init__(self, user: Callable[[dict], bool], key: SigningKey = AGENT_PROVIDER_KEY,
                 issuer: str = AGENT_PROVIDER_ID):
        self._user = user
        self._key = key
        self._issuer = issuer

    def approve(self, checkout_mandate: dict, payment_mandate: dict, display: dict,
                ttl_override: Optional[int] = None) -> Mandates:
        approved = self._user(display)
        trace.note("agent", "Trusted Surface: user reviews exact cart & payment", display, ok=approved)
        if not approved:
            raise VerificationError("user_declined", "user declined on the trusted surface")
        if ttl_override is not None:
            now = int(time.time())
            for m in (checkout_mandate, payment_mandate):
                m["exp"] = now + ttl_override
        cm = sdjwt.issue([checkout_mandate], self._key, self._issuer)
        pm = sdjwt.issue([payment_mandate], self._key, self._issuer)
        trace.note("agent", "Agent Provider signs Checkout + Payment Mandates (SD-JWT, ES256)", {
            "checkout_mandate": cm, "payment_mandate": pm})
        return Mandates(cm, pm, payment_mandate["transaction_id"])


class ShoppingAgent:
    def __init__(self, surface: Optional[TrustedSurface] = None, instrument: Optional[dict] = None):
        self.http = PartyClient("agent")
        self.surface = surface or TrustedSurface(user=lambda display: True)
        self.instrument = instrument or {"id": "pi_visa_4242", "type": "card", "description": "Visa ••••4242"}
        self.merchant_keys: Optional[KeyRing] = None

    async def discover(self) -> dict:
        profile = (await self.http.call("merchant", "GET", "/.well-known/ucp", label="discover UCP profile")).json()
        caps = profile["ucp"]["capabilities"]
        ok = AP2_CAP in caps
        trace.check("agent", "merchant supports AP2 mandates", ok, code=None if ok else "mandates_not_supported")
        if not ok:
            raise VerificationError("mandates_not_supported", "merchant does not advertise AP2")
        self.merchant_keys = KeyRing(profile["keys"])
        return profile

    async def create_checkout(self, line_items: List[dict]) -> dict:
        resp = await self.http.call("merchant", "POST", "/ucp/v1/checkout-sessions", label="create checkout",
                                    headers={"UCP-Agent": f'profile="{PROFILE_URL}"',
                                             "Idempotency-Key": uuid.uuid4().hex},
                                    json={"line_items": line_items})
        if resp.status_code >= 400:
            raise VerificationError(resp.json()["error"]["code"], resp.json()["error"]["message"])
        checkout = resp.json()
        self.verify_merchant_authorization(checkout)
        return checkout

    def checkout_jwt(self, checkout: dict) -> str:
        payload = canonicalize({k: v for k, v in checkout.items() if k != "ap2"})
        return jws.attach(checkout["ap2"]["merchant_authorization"], payload)

    def verify_merchant_authorization(self, checkout: dict) -> None:
        """UCP: the platform MUST verify the business signature before showing the checkout."""
        try:
            jws.verify_compact(self.checkout_jwt(checkout), self.merchant_keys)
        except (jws.JWSError, KeyError) as e:
            trace.check("agent", "merchant_authorization signature", False, str(e), "merchant_authorization_invalid")
            raise VerificationError("merchant_authorization_invalid", str(e)) from None
        trace.check("agent", "merchant_authorization signature", True, "checkout terms are merchant-attested")

    def display(self, checkout: dict) -> dict:
        """What the Trusted Surface shows the user: exactly the content that will be signed."""
        total = next(t["amount"] for t in checkout["totals"] if t["type"] == "total")
        return {
            "merchant": checkout["merchant"]["name"],
            "merchant_website": checkout["merchant"]["website"],
            "checkout_id": checkout["id"],
            "items": [{"title": li["item"]["title"], "quantity": li["quantity"],
                       "amount": f'{li["totals"][-1]["amount"] / 100:.2f}'} for li in checkout["line_items"]],
            "totals": {t["type"]: f'{t["amount"] / 100:.2f}' for t in checkout["totals"]},
            "total": f'{total / 100:.2f} {checkout["currency"]}',
            "pay_with": self.instrument["description"],
        }

    def mandate_contents(self, checkout: dict):
        cjwt = self.checkout_jwt(checkout)
        total = next(t["amount"] for t in checkout["totals"] if t["type"] == "total")
        cm = build_checkout_mandate(cjwt, MANDATE_TTL_SECONDS)
        pm = build_payment_mandate(checkout_hash(cjwt), checkout["merchant"], total, checkout["currency"],
                                   self.instrument, MANDATE_TTL_SECONDS,
                                   risk_data={"device": "sandbox", "session": "human_present"})
        return cm, pm

    def request_mandates(self, checkout: dict, ttl_override: Optional[int] = None) -> Mandates:
        cm, pm = self.mandate_contents(checkout)
        return self.surface.approve(cm, pm, self.display(checkout), ttl_override)

    async def get_credential(self, mandates: Mandates) -> str:
        resp = await self.http.call("cp", "POST", "/v1/credentials", label="request scoped payment credential",
                                    json={"payment_mandate": mandates.payment_mandate})
        if resp.status_code >= 400:
            err = resp.json()["error"]
            raise VerificationError(err["code"], err["message"])
        return resp.json()["credential"]

    def complete_body(self, mandates: Mandates, credential: str) -> dict:
        return {
            "payment": {"instruments": [{
                "id": "instr_1",
                "handler_id": "acg_ap2_1",
                "type": "card",
                "selected": True,
                "display": {"description": self.instrument["description"]},
                "credential": {
                    "type": "ap2.payment_mandate+network_token",
                    # Composite token: closed Payment Mandate + CP-issued scoped credential.
                    "token": {"payment_mandate": mandates.payment_mandate, "credential": credential},
                },
            }]},
            "ap2": {"checkout_mandate": mandates.checkout_mandate},
        }

    async def complete(self, checkout_id: str, body: dict):
        return await self.http.call("merchant", "POST", f"/ucp/v1/checkout-sessions/{checkout_id}/complete",
                                    label="complete checkout", json=body)
