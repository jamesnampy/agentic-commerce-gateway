"""The sandbox 'world': party identities, keys and static configuration.

Keys are generated fresh per process. Each party only uses the keys it would
really hold; public keys are distributed via profiles / trust lists below.
"""
from __future__ import annotations

import os

from .crypto.keys import KeyRing, SigningKey

BASE_URL = "http://acg.local"  # in-process host; no real network calls are made
UCP_VERSION = "2026-08-25"

# --- Trusted Agent Provider (AP2 role: Trusted Surface + mandate signer) -------
AGENT_PROVIDER_ID = "https://agent-provider.example"
AGENT_PROVIDER_KEY = SigningKey.generate("agent-provider-key-1")

# --- Merchant (UCP business) ---------------------------------------------------
MERCHANT_KEY = SigningKey.generate("merchant-2026-11")
MERCHANT_IDENTITY = {
    "id": "merchant_baseline",
    "name": "Baseline Tennis Supply",
    "website": "https://baseline-tennis.example",
}
MERCHANT_API_KEY = "sk_test_baseline"  # merchant -> acquirer gateway credential

# --- Credential Provider (issuer wallet / network token service) ---------------
CREDENTIAL_PROVIDER_ID = "https://credential-provider.example"
CREDENTIAL_PROVIDER_KEY = SigningKey.generate("cp-key-1")
# Shared secret between the token service and issuer for cryptogram validation.
# Stand-in for real token-cryptogram keys (e.g. network TAVV / DSRP keys).
TOKEN_CRYPTOGRAM_SECRET = os.urandom(32)

# --- Acquirer gateway (AP2 role: Merchant Payment Processor) -------------------
GATEWAY_ID = "https://acquirer-gateway.example"
GATEWAY_KEY = SigningKey.generate("acg-gateway-key-1")

# --- Trust lists (who trusts whose keys) ---------------------------------------
def agent_provider_trust() -> KeyRing:
    """Verifiers' list of Trusted Agent Providers (AP2 'trusted platform provider' model)."""
    return KeyRing([AGENT_PROVIDER_KEY.public_jwk()])


def credential_provider_trust() -> KeyRing:
    return KeyRing([CREDENTIAL_PROVIDER_KEY.public_jwk()])


MANDATE_TTL_SECONDS = 600
CLOCK_SKEW_SECONDS = 60
