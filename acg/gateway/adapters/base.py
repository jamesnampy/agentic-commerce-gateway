"""Network adapter boundary. The gateway API speaks abstract AuthRequest/AuthResult;
adapters translate to a network wire format (ISO 8583 today; others can be swapped in)."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from ..boarding import BoardedMerchant


@dataclass
class AuthRequest:
    payment_id: str
    merchant: BoardedMerchant
    amount: int               # minor units
    currency: str             # ISO 4217 alpha
    credential: dict          # verified CP credential claims (DPAN, cryptogram, ECI, ...)
    ap2_transaction_id: str
    payment_mandate_hash: str
    agent_provider_id: str
    ap2_mode: str = "human_present"


@dataclass
class AuthResult:
    approved: bool
    response_code: str
    auth_code: Optional[str] = None
    network_transaction_id: Optional[str] = None
    reason: Optional[str] = None
    wire_request: dict = field(default_factory=dict)
    wire_response: dict = field(default_factory=dict)


class NetworkAdapter:
    name = "abstract"

    async def authorize(self, req: AuthRequest) -> AuthResult:  # pragma: no cover
        raise NotImplementedError
