"""ISO 8583-style adapter (JSON rendering of an 0100/0110 exchange).

Standard data elements follow common ISO 8583:1987 usage. Network-specific
placements are NOT final:
  PLACEHOLDER  DE22/DE25 values for agent-initiated tokenized e-commerce
  PLACEHOLDER  token_data block (cryptogram/ECI/TRID) — real placement varies by network
               (e.g. Visa field 126 / Mastercard DE48 subelements)
  PLACEHOLDER  agentic_data block — to be mapped to Visa Intelligent Commerce /
               Mastercard Agent Pay agentic fields once specs are in hand
"""
from __future__ import annotations

import random
import string
import time

from ...net import PartyClient
from .base import AuthRequest, AuthResult, NetworkAdapter

CURRENCY_NUMERIC = {"USD": "840", "EUR": "978", "GBP": "826", "CAD": "124"}


def _ans(value: str, length: int) -> str:
    return value[:length].ljust(length)


class Iso8583Adapter(NetworkAdapter):
    name = "iso8583"

    def __init__(self):
        self.http = PartyClient("gateway")

    def build_0100(self, req: AuthRequest) -> dict:
        m, c = req.merchant, req.credential
        now = time.gmtime()
        return {
            "MTI": "0100",
            "DE2": c["dpan"],                                   # PAN (network token / DPAN)
            "DE3": "000000",                                    # processing code: purchase
            "DE4": f"{req.amount:012d}",                        # amount, minor units
            "DE7": time.strftime("%m%d%H%M%S", now),           # transmission date/time (UTC)
            "DE11": "".join(random.choices(string.digits, k=6)),  # STAN
            "DE14": c["exp_yymm"],                              # token expiry
            "DE18": m.mcc,                                      # merchant category code
            "DE22": "810",   # PLACEHOLDER POS entry mode: e-commerce, credential on file/token
            "DE25": "59",    # PLACEHOLDER POS condition: e-commerce
            "DE37": req.payment_id.replace("pay_", "")[:12].upper(),  # retrieval reference number
            "DE41": _ans(m.terminal_id, 8),
            "DE42": _ans(m.mid, 15),
            "DE43": _ans(m.legal_name, 25) + _ans(m.city, 13) + m.country,
            "DE49": CURRENCY_NUMERIC[req.currency],
            "token_data": {  # PLACEHOLDER placement
                "cryptogram": c["cryptogram"],
                "eci": c["eci"],
                "token_requestor_id": c["token_requestor_id"],
            },
            "agentic_data": {  # PLACEHOLDER placement and field names
                "ap2_transaction_id": req.ap2_transaction_id,
                "ap2_mode": req.ap2_mode,
                "payment_mandate_hash": req.payment_mandate_hash,
                "agent_provider_id": req.agent_provider_id,
                "merchant_website": m.website,
            },
        }

    async def authorize(self, req: AuthRequest) -> AuthResult:
        wire = self.build_0100(req)
        resp = (await self.http.call("issuer", "POST", "/iso8583", json=wire, label="ISO 8583 0100 authorization")).json()
        return AuthResult(
            approved=resp.get("DE39") == "00",
            response_code=resp.get("DE39", "96"),
            auth_code=resp.get("DE38"),
            network_transaction_id=resp.get("network_transaction_id"),
            reason=resp.get("reason"),
            wire_request=wire,
            wire_response=resp,
        )
