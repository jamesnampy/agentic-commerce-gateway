"""EC P-256 signing keys and JWK (RFC 7517) export/import."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Iterable

from cryptography.hazmat.primitives.asymmetric import ec

from .b64 import b64d, b64e


@dataclass
class SigningKey:
    kid: str
    private: ec.EllipticCurvePrivateKey

    @classmethod
    def generate(cls, kid: str) -> "SigningKey":
        return cls(kid=kid, private=ec.generate_private_key(ec.SECP256R1()))

    def public_jwk(self) -> dict:
        nums = self.private.public_key().public_numbers()
        return {
            "kty": "EC",
            "crv": "P-256",
            "x": b64e(nums.x.to_bytes(32, "big")),
            "y": b64e(nums.y.to_bytes(32, "big")),
            "kid": self.kid,
            "alg": "ES256",
            "use": "sig",
        }


def public_key_from_jwk(jwk: dict) -> ec.EllipticCurvePublicKey:
    if jwk.get("kty") != "EC" or jwk.get("crv") != "P-256":
        raise ValueError("only EC P-256 keys are supported")
    x = int.from_bytes(b64d(jwk["x"]), "big")
    y = int.from_bytes(b64d(jwk["y"]), "big")
    return ec.EllipticCurvePublicNumbers(x, y, ec.SECP256R1()).public_key()


class KeyRing:
    """A verifier's trust list: kid -> public key. Unknown kid = untrusted."""

    def __init__(self, jwks: Iterable[dict] = ()):
        self._keys: Dict[str, ec.EllipticCurvePublicKey] = {}
        for jwk in jwks:
            self.add(jwk)

    def add(self, jwk: dict) -> None:
        self._keys[jwk["kid"]] = public_key_from_jwk(jwk)

    def get(self, kid: str) -> ec.EllipticCurvePublicKey:
        if kid not in self._keys:
            raise KeyError(kid)
        return self._keys[kid]
