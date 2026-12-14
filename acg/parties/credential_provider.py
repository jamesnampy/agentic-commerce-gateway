"""Credential Provider: issuer wallet / network-token service (AP2 role: CP).

Verifies the Payment Mandate, then returns a payment credential scoped to that
exact transaction: a network token (DPAN) + a cryptogram bound to
transaction_id/amount, wrapped in a CP-signed JWS so downstream parties can check the scope.

PLACEHOLDER: real network tokens come from VTS / MDES with network-defined
cryptogram formats (TAVV, DSRP, etc.). Values here are sandbox stand-ins.
"""
from __future__ import annotations

import hashlib
import hmac
import time

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from .. import trace
from ..ap2.mandates import PAYMENT_VCT, verify_mandate
from ..crypto import jws
from ..crypto.b64 import b64e
from ..crypto.jcs import canonicalize
from ..errors import VerificationError
from ..world import (
    CREDENTIAL_PROVIDER_ID,
    CREDENTIAL_PROVIDER_KEY,
    TOKEN_CRYPTOGRAM_SECRET,
    agent_provider_trust,
)

# User's enrolled instruments at this credential provider (instrument id -> network token).
WALLET = {
    "pi_visa_4242": {"dpan": "4895370012003478", "exp_yymm": "2911", "brand": "visa",
                     "token_requestor_id": "40010030273"},
    "pi_visa_decline": {"dpan": "4895370099990002", "exp_yymm": "2911", "brand": "visa",
                        "token_requestor_id": "40010030273"},
}

app = FastAPI(title="Credential Provider (sandbox token service)")


def cryptogram(dpan: str, transaction_id: str, amount: int, currency: str) -> str:
    msg = f"{dpan}|{transaction_id}|{amount}|{currency}".encode()
    return b64e(hmac.new(TOKEN_CRYPTOGRAM_SECRET, msg, hashlib.sha256).digest()[:20])


@app.post("/v1/credentials")
async def issue_credential(request: Request):
    body = await request.json()

    def on_check(name, ok, detail, code):
        trace.check("cp", f"payment mandate: {name}", ok, detail, code)

    try:
        mandate = verify_mandate(body.get("payment_mandate", ""), agent_provider_trust(), PAYMENT_VCT,
                                 time.time(), on_check)
        instrument_id = mandate["payment_instrument"]["id"]
        if instrument_id not in WALLET:
            trace.check("cp", "instrument enrolled for this user", False, code="unknown_instrument")
            raise VerificationError("unknown_instrument", f"instrument {instrument_id} not enrolled")
        trace.check("cp", "instrument enrolled for this user", True, instrument_id)
    except VerificationError as e:
        return JSONResponse(status_code=400, content={"error": e.as_dict()})

    tok = WALLET[instrument_id]
    amt = mandate["payment_amount"]
    now = int(time.time())
    claims = {
        "iss": CREDENTIAL_PROVIDER_ID,
        "iat": now,
        "exp": mandate["exp"],
        "type": "network_token",
        "brand": tok["brand"],
        "dpan": tok["dpan"],
        "exp_yymm": tok["exp_yymm"],
        "token_requestor_id": tok["token_requestor_id"],
        "cryptogram": cryptogram(tok["dpan"], mandate["transaction_id"], amt["amount"], amt["currency"]),
        "eci": "07",  # PLACEHOLDER: tokenized e-commerce ECI per network rules
        # Scope binding: this credential is only valid for this checkout, amount and payee.
        "bound_transaction_id": mandate["transaction_id"],
        "bound_amount": amt,
        "bound_payee_id": mandate["payee"]["id"],
    }
    credential = jws.sign_compact(canonicalize(claims), CREDENTIAL_PROVIDER_KEY, {"typ": "ap2-scoped-credential+jwt"})
    trace.note("cp", "issued network token + cryptogram scoped to transaction_id", {
        "dpan": f"{tok['dpan'][:6]}******{tok['dpan'][-4:]}", "bound_transaction_id": mandate["transaction_id"],
        "bound_amount": amt})
    return {"credential": credential}
