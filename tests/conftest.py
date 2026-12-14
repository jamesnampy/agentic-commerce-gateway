import asyncio
import sys
from pathlib import Path

import httpx
import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from acg.app import app  # noqa: E402  (also wires acg.net to the app)
from acg.parties.agent import ShoppingAgent  # noqa: E402
from acg.scenarios import DEFAULT_CART  # noqa: E402
from acg.world import MERCHANT_API_KEY  # noqa: E402


def run(coro):
    return asyncio.run(coro)


async def prepare_authorization():
    """Drive a legitimate flow up to the point where the merchant would call the gateway.
    Returns (agent, checkout, mandates, gateway_request_body)."""
    agent = ShoppingAgent()
    await agent.discover()
    checkout = await agent.create_checkout(DEFAULT_CART)
    mandates = agent.request_mandates(checkout)
    credential = await agent.get_credential(mandates)
    total = next(t["amount"] for t in checkout["totals"] if t["type"] == "total")
    body = {
        "merchant_reference": checkout["id"],
        "amount": {"value": total, "currency": "USD"},
        "checkout_jwt": agent.checkout_jwt(checkout),
        "payment_token": {"payment_mandate": mandates.payment_mandate, "credential": credential},
    }
    return agent, checkout, mandates, body


async def gateway_authorize(body, api_key=MERCHANT_API_KEY):
    async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://acg.local") as c:
        return await c.post("/gateway/v1/payments/authorize", json=body,
                            headers={"Authorization": f"Bearer {api_key}"})


@pytest.fixture
def prepared():
    return run(prepare_authorization())
