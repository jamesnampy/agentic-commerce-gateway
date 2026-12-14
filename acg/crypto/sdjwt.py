"""Minimal SD-JWT as used by AP2 v0.2 mandates.

Shape (matches the AP2 spec examples):
  issuer-signed JWT payload: {"iss", "iat", "_sd_alg": "sha-256",
                              "delegate_payload": [{"...": <digest>}]}
  disclosure:   b64url(json([salt, <mandate content>]))
  digest:       b64url(sha256(ascii(disclosure)))
  presentation: <jwt>~<disclosure>~

Scope: human-present closed mandates, signed by a Trusted Agent Provider.
Not implemented (phase 2): open mandates, key-binding JWTs (`cnf` / kb+sd-jwt),
nested selective disclosure inside constraint arrays.
"""
from __future__ import annotations

import json
import os
import time
from dataclasses import dataclass
from typing import List, Optional

from .b64 import b64d, b64e, sha256_b64
from .jws import JWSError, sign_compact, verify_compact
from .keys import KeyRing, SigningKey


class SDJWTError(ValueError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code


@dataclass
class VerifiedSDJWT:
    header: dict
    issuer_payload: dict
    mandates: List[dict]
    presentation: str


def make_disclosure(value: dict, salt: Optional[str] = None) -> str:
    salt = salt or b64e(os.urandom(16))
    return b64e(json.dumps([salt, value], separators=(",", ":"), ensure_ascii=False).encode())


def issue(mandates: List[dict], key: SigningKey, issuer: str, typ: str = "dc+sd-jwt") -> str:
    disclosures = [make_disclosure(m) for m in mandates]
    payload = {
        "iss": issuer,
        "iat": int(time.time()),
        "_sd_alg": "sha-256",
        "delegate_payload": [{"...": sha256_b64(d)} for d in disclosures],
    }
    jwt = sign_compact(json.dumps(payload, separators=(",", ":")).encode(), key, {"typ": typ})
    return "~".join([jwt, *disclosures]) + "~"


def split(presentation: str):
    if not presentation.endswith("~"):
        raise SDJWTError("invalid_credential", "SD-JWT without key binding must end with '~'")
    parts = presentation.split("~")[:-1]
    if not parts:
        raise SDJWTError("invalid_credential", "empty SD-JWT")
    return parts[0], parts[1:]


def decode_disclosure(disclosure: str) -> list:
    try:
        decoded = json.loads(b64d(disclosure))
    except Exception:
        raise SDJWTError("invalid_credential", "disclosure is not base64url JSON") from None
    if not (isinstance(decoded, list) and len(decoded) == 2 and isinstance(decoded[1], dict)):
        raise SDJWTError("invalid_credential", "disclosure must be [salt, object]")
    return decoded


def verify(presentation: str, keys: KeyRing) -> VerifiedSDJWT:
    jwt, disclosures = split(presentation)
    try:
        header, payload_bytes = verify_compact(jwt, keys)
    except JWSError as e:
        raise SDJWTError("mandate_invalid_signature", f"issuer JWT: {e}") from None
    payload = json.loads(payload_bytes)
    if payload.get("_sd_alg", "sha-256") != "sha-256":
        raise SDJWTError("invalid_credential", "only sha-256 _sd_alg is supported")

    by_digest = {sha256_b64(d): d for d in disclosures}
    referenced = [entry.get("...") for entry in payload.get("delegate_payload", [])]
    mandates = []
    for digest in referenced:
        if digest not in by_digest:
            # Either the disclosure was altered (digest changes) or withheld.
            raise SDJWTError("invalid_credential", "disclosure missing or altered (digest mismatch)")
        mandates.append(decode_disclosure(by_digest[digest])[1])
    if set(by_digest) - set(referenced):
        raise SDJWTError("invalid_credential", "unreferenced disclosure present")
    return VerifiedSDJWT(header=header, issuer_payload=payload, mandates=mandates, presentation=presentation)


def presentation_hash(presentation: str) -> str:
    """Hash used for receipt `reference`, computed like sd_hash (over the full presentation)."""
    return sha256_b64(presentation)
