"""AP2 v0.2 Checkout and Payment Mandates (closed, human-present)."""
from __future__ import annotations

import time
from typing import Optional

from ..crypto import sdjwt
from ..crypto.b64 import sha256_b64
from ..crypto.keys import KeyRing
from ..errors import VerificationError
from ..world import CLOCK_SKEW_SECONDS

CHECKOUT_VCT = "mandate.checkout.1"
PAYMENT_VCT = "mandate.payment.1"


def checkout_hash(checkout_jwt: str) -> str:
    """b64url(sha256(checkout_jwt)). Also the Payment Mandate's transaction_id."""
    return sha256_b64(checkout_jwt)


def build_checkout_mandate(checkout_jwt: str, ttl: int, now: Optional[int] = None) -> dict:
    now = int(now if now is not None else time.time())
    return {
        "vct": CHECKOUT_VCT,
        "checkout_jwt": checkout_jwt,
        "checkout_hash": checkout_hash(checkout_jwt),
        "iat": now,
        "exp": now + ttl,
    }


def build_payment_mandate(transaction_id: str, payee: dict, amount: int, currency: str,
                          instrument: dict, ttl: int, risk_data: Optional[dict] = None,
                          now: Optional[int] = None) -> dict:
    now = int(now if now is not None else time.time())
    m = {
        "vct": PAYMENT_VCT,
        "transaction_id": transaction_id,
        "payee": payee,
        "payment_amount": {"amount": amount, "currency": currency},
        "payment_instrument": instrument,
        "iat": now,
        "exp": now + ttl,
    }
    if risk_data:
        m["risk_data"] = risk_data
    return m


def verify_mandate(presentation: str, trust: KeyRing, expected_vct: str, now: float,
                   on_check=None) -> dict:
    """Verify a closed mandate SD-JWT: signature, disclosures, vct, time window.

    `on_check(name, ok, detail, code)` is called per check so callers can trace them.
    Returns the mandate content. Raises VerificationError.
    """
    def report(name, ok, detail="", code=None):
        if on_check:
            on_check(name, ok, detail, code)

    try:
        verified = sdjwt.verify(presentation, trust)
    except sdjwt.SDJWTError as e:
        name = "mandate signature (trusted agent provider)" if e.code == "mandate_invalid_signature" \
            else "disclosure integrity"
        if e.code != "mandate_invalid_signature":
            report("mandate signature (trusted agent provider)", True)
        report(name, False, str(e), e.code)
        raise VerificationError(e.code, str(e), name) from None
    report("mandate signature (trusted agent provider)", True,
           f"kid={verified.header.get('kid')} iss={verified.issuer_payload.get('iss')}")

    if len(verified.mandates) != 1:
        report("disclosure integrity", False, "expected exactly one closed mandate", "invalid_credential")
        raise VerificationError("invalid_credential", "expected exactly one closed mandate", "disclosure integrity")
    mandate = verified.mandates[0]
    if mandate.get("vct") != expected_vct:
        msg = f"vct {mandate.get('vct')!r} != {expected_vct!r}"
        report("disclosure integrity", False, msg, "invalid_credential")
        raise VerificationError("invalid_credential", msg, "disclosure integrity")
    report("disclosure integrity", True, f"digest matches, vct={expected_vct}")

    exp, iat = mandate.get("exp"), mandate.get("iat")
    if not isinstance(exp, int) or exp + CLOCK_SKEW_SECONDS < now:
        msg = f"mandate expired at {exp}, now {int(now)}"
        report("mandate time window", False, msg, "mandate_expired")
        raise VerificationError("mandate_expired", msg, "mandate time window")
    if isinstance(iat, int) and iat - CLOCK_SKEW_SECONDS > now:
        msg = "mandate issued in the future"
        report("mandate time window", False, msg, "invalid_credential")
        raise VerificationError("invalid_credential", msg, "mandate time window")
    report("mandate time window", True, f"expires in {int(exp - now)}s")
    return mandate
