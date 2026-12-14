"""Network + issuer simulator. Receives the ISO 8583-style 0100, returns 0110.

Decision rules (sandbox):
  - token cryptogram must validate for (DPAN, ap2 transaction_id, amount, currency)  -> else 05
  - agentic data block must be present (issuer policy for agent-initiated payments) -> else 05
  - amount over 1,000.00                                                            -> 61
  - DPAN on the decline list                                                        -> 05
  - otherwise                                                                       -> 00 approved
`reason` is a sandbox-only field to explain the decision; real 0110s carry only codes.
"""
from __future__ import annotations

import hmac
import random
import string

from fastapi import FastAPI, Request

from .. import trace
from .credential_provider import cryptogram

DECLINE_DPANS = {"4895370099990002"}
AMOUNT_LIMIT = 100000

app = FastAPI(title="Network / Issuer simulator")


def _respond(req: dict, code: str, reason: str) -> dict:
    resp = {"MTI": "0110", "DE2": req.get("DE2", "")[:6] + "******" + req.get("DE2", "")[-4:],
            "DE4": req.get("DE4"), "DE11": req.get("DE11"), "DE37": req.get("DE37"),
            "DE39": code, "reason": reason}
    if code == "00":
        resp["DE38"] = "".join(random.choices(string.ascii_uppercase + string.digits, k=6))
        # PLACEHOLDER: network transaction identifier (e.g. Visa TID / MC Trace ID)
        resp["network_transaction_id"] = "".join(random.choices(string.digits, k=15))
    trace.check("issuer", "authorization decision", code == "00", f"DE39={code} {reason}",
                None if code == "00" else f"issuer_{code}")
    return resp


@app.post("/iso8583")
async def authorize(request: Request):
    req = await request.json()
    token = req.get("token_data") or {}
    agentic = req.get("agentic_data") or {}
    amount = int(req.get("DE4", "0"))
    currency = {"840": "USD"}.get(req.get("DE49", ""), "")

    if not agentic.get("ap2_transaction_id"):
        return _respond(req, "05", "agentic_data_missing")
    expected = cryptogram(req.get("DE2", ""), agentic["ap2_transaction_id"], amount, currency)
    if not hmac.compare_digest(expected, token.get("cryptogram", "")):
        return _respond(req, "05", "cryptogram_invalid")
    if amount > AMOUNT_LIMIT:
        return _respond(req, "61", "exceeds_amount_limit")
    if req.get("DE2") in DECLINE_DPANS:
        return _respond(req, "05", "do_not_honor")
    return _respond(req, "00", "approved")
