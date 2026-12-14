"""Merchant boarding records held by the acquirer. The API key identifies the boarded merchant;
the gateway never trusts merchant identity asserted in the request body."""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, Optional

from ..world import MERCHANT_API_KEY, MERCHANT_IDENTITY


@dataclass(frozen=True)
class BoardedMerchant:
    merchant_id: str      # identity the agent/user sees (AP2 payee.id)
    website: str          # AP2 payee.website
    legal_name: str
    mid: str              # acquirer merchant ID (DE42)
    terminal_id: str      # DE41
    mcc: str              # DE18
    city: str
    country: str          # ISO 3166 alpha-2
    api_key: str


REGISTRY: Dict[str, BoardedMerchant] = {}


def board(m: BoardedMerchant) -> None:
    REGISTRY[m.api_key] = m


def lookup(api_key: str) -> Optional[BoardedMerchant]:
    return REGISTRY.get(api_key)


board(BoardedMerchant(
    merchant_id=MERCHANT_IDENTITY["id"], website=MERCHANT_IDENTITY["website"],
    legal_name=MERCHANT_IDENTITY["name"], mid="000000012345678", terminal_id="AGNT0001",
    mcc="5941", city="NEW YORK", country="US", api_key=MERCHANT_API_KEY,
))
# A second, legitimately boarded merchant, used to show a token can't be spent elsewhere.
board(BoardedMerchant(
    merchant_id="merchant_rogue", website="https://rogue-electronics.example",
    legal_name="Rogue Electronics", mid="000000087654321", terminal_id="AGNT0002",
    mcc="5732", city="NEWARK", country="US", api_key="sk_test_rogue",
))
