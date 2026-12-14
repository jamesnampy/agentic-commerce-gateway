"""base64url without padding (RFC 7515 §2)."""
from __future__ import annotations

import base64
import hashlib


def b64e(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64d(data: str) -> bytes:
    pad = "=" * (-len(data) % 4)
    return base64.urlsafe_b64decode(data + pad)


def sha256_b64(data: str) -> str:
    """b64url(sha256(ascii(data))) — used for checkout_hash, transaction_id, SD-JWT digests."""
    return b64e(hashlib.sha256(data.encode("ascii")).digest())
