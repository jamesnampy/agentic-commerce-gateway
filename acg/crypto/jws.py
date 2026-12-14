"""ES256 JWS: compact, detached-payload (RFC 7515 Appendix F) and attach/detach.

ECDSA is non-deterministic, which AP2 v0.2 requires for the Checkout JWT so the
checkout hash cannot be pre-computed (rainbow-table resistance).
"""
from __future__ import annotations

import json
from typing import Optional, Tuple

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)

from .b64 import b64d, b64e
from .keys import KeyRing, SigningKey

ALLOWED_ALGS = {"ES256"}


class JWSError(ValueError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


def _raw_sign(signing_input: bytes, key: SigningKey) -> bytes:
    der = key.private.sign(signing_input, ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def _raw_verify(signing_input: bytes, sig: bytes, pub: ec.EllipticCurvePublicKey) -> None:
    if len(sig) != 64:
        raise JWSError("bad_signature", "ES256 signature must be 64 bytes")
    der = encode_dss_signature(int.from_bytes(sig[:32], "big"), int.from_bytes(sig[32:], "big"))
    try:
        pub.verify(der, signing_input, ec.ECDSA(hashes.SHA256()))
    except InvalidSignature:
        raise JWSError("bad_signature", "signature does not verify") from None


def _header(key: SigningKey, extra: Optional[dict]) -> str:
    h = {"alg": "ES256", "kid": key.kid}
    if extra:
        h.update(extra)
    return b64e(json.dumps(h, separators=(",", ":")).encode())


def sign_compact(payload: bytes, key: SigningKey, header_extra: Optional[dict] = None) -> str:
    eh = _header(key, header_extra)
    ep = b64e(payload)
    sig = _raw_sign(f"{eh}.{ep}".encode("ascii"), key)
    return f"{eh}.{ep}.{b64e(sig)}"


def decode_header(token: str) -> dict:
    try:
        return json.loads(b64d(token.split(".")[0]))
    except Exception:
        raise JWSError("malformed", "cannot decode JWS header") from None


def verify_compact(token: str, keys: KeyRing) -> Tuple[dict, bytes]:
    parts = token.split(".")
    if len(parts) != 3 or not parts[1]:
        raise JWSError("malformed", "expected compact JWS with attached payload")
    header = decode_header(token)
    if header.get("alg") not in ALLOWED_ALGS:
        raise JWSError("bad_alg", f"alg {header.get('alg')!r} not accepted")
    try:
        pub = keys.get(header.get("kid", ""))
    except KeyError:
        raise JWSError("unknown_key", f"kid {header.get('kid')!r} is not on the trust list") from None
    _raw_verify(f"{parts[0]}.{parts[1]}".encode("ascii"), b64d(parts[2]), pub)
    return header, b64d(parts[1])


def detach(token: str) -> str:
    h, _, s = token.split(".")
    return f"{h}..{s}"


def attach(detached: str, payload: bytes) -> str:
    h, empty, s = detached.split(".")
    if empty:
        raise JWSError("malformed", "expected detached JWS (header..signature)")
    return f"{h}.{b64e(payload)}.{s}"


def verify_detached(detached: str, payload: bytes, keys: KeyRing) -> dict:
    header, _ = verify_compact(attach(detached, payload), keys)
    return header
