"""Scenario runner shared by the demo page, trace page, CLI and tests.

A run has two phases so a real person can sit in the middle:
  1. start_run:  agent discovers the merchant and builds a signed checkout -> Trusted Surface display
  2. finish_run: user approves/declines -> mandates -> credential -> complete -> gateway -> issuer
Every message and check in both phases is recorded on the run's own trace.
"""
from __future__ import annotations

import copy
import json
import time
import uuid
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Dict, List, Optional

from . import faults, trace
from .ap2.mandates import checkout_hash
from .crypto import sdjwt
from .crypto.b64 import b64d, b64e
from .crypto.keys import SigningKey
from .errors import VerificationError
from .net import PartyClient
from .parties.agent import Mandates, ShoppingAgent, TrustedSurface
from .world import AGENT_PROVIDER_ID, MERCHANT_API_KEY

SCENARIOS: "OrderedDict[str, dict]" = OrderedDict([
    ("happy", {"title": "Normal purchase", "attacker": None,
               "story": "User approves the exact cart; every party verifies; issuer approves.",
               "expect": ("approved", None, None)}),
    ("user_declines", {"title": "User declines on the Trusted Surface", "attacker": None,
                       "story": "Nothing is signed, so no party can be asked to pay.",
                       "expect": ("blocked", "agent", "user_declined")}),
    ("tampered_checkout", {"title": "Agent rewrites the cart price", "attacker": "agent",
                           "story": "A compromised agent halves the price before the user signs. The merchant's "
                                    "signature over the checkout no longer verifies.",
                           "expect": ("blocked", "merchant", "merchant_authorization_invalid")}),
    ("missing_mandate", {"title": "Agent skips the Checkout Mandate", "attacker": "agent",
                         "story": "AP2 was negotiated, so the session is locked: no mandate, no order.",
                         "expect": ("blocked", "merchant", "mandate_required")}),
    ("bad_signature", {"title": "Agent forges mandates with its own key", "attacker": "agent",
                       "story": "The agent signs mandates itself, reusing the provider's key id. "
                                "The credential provider refuses to release a credential.",
                       "expect": ("blocked", "cp", "mandate_invalid_signature")}),
    ("tamper_disclosure", {"title": "Agent edits the signed Payment Mandate", "attacker": "agent",
                           "story": "After getting the credential, the agent edits the mandate's amount. "
                                    "The SD-JWT disclosure digest breaks at the gateway.",
                           "expect": ("blocked", "gateway", "invalid_credential")}),
    ("tamper_amount", {"title": "Merchant up-charges at authorization", "attacker": "merchant",
                       "story": "Merchant asks the acquirer for $50 more than the user approved.",
                       "expect": ("blocked", "gateway", "amount_mismatch")}),
    ("rogue_merchant", {"title": "Token presented by a different merchant", "attacker": "merchant",
                        "story": "Another boarded merchant tries to spend a token issued for Baseline Tennis.",
                        "expect": ("blocked", "gateway", "payee_mismatch")}),
    ("replay", {"title": "Replay an approved authorization", "attacker": "merchant",
                "story": "The purchase is approved; the same authorization is then re-submitted.",
                "expect": ("blocked", "gateway", "replay_detected")}),
    ("expired", {"title": "Mandate presented too late", "attacker": None,
                 "story": "Authorization arrives an hour after the user approved (mandate TTL 10 min).",
                 "expect": ("blocked", "gateway", "mandate_expired")}),
    ("issuer_decline", {"title": "Issuer declines", "attacker": None,
                        "story": "All AP2 checks pass; the issuer declines the card (DE39=05).",
                        "expect": ("declined", "issuer", "issuer_declined_05")}),
])

FAULTS = {
    "tamper_amount": {"merchant.auth_amount_delta": 5000},
    "expired": {"gateway.clock_offset": 3600},
}

DEFAULT_CART = [{"item": {"id": "racket_pro_98"}, "quantity": 1},
                {"item": {"id": "balls_4pk"}, "quantity": 2}]


@dataclass
class Run:
    id: str
    scenario: str
    created: float
    events: List[dict] = field(default_factory=list)
    phase: str = "new"          # new -> awaiting_approval -> done
    display: Optional[dict] = None
    outcome: Optional[dict] = None
    agent: Optional[ShoppingAgent] = None
    checkout: Optional[dict] = None
    approved: Optional[bool] = None

    def summary(self) -> dict:
        return {"id": self.id, "scenario": self.scenario, "title": SCENARIOS[self.scenario]["title"],
                "created": self.created, "phase": self.phase, "outcome": self.outcome}

    def full(self) -> dict:
        return {**self.summary(), "story": SCENARIOS[self.scenario]["story"],
                "attacker": SCENARIOS[self.scenario]["attacker"], "display": self.display,
                "events": self.events}


RUNS: "OrderedDict[str, Run]" = OrderedDict()
MAX_RUNS = 100


def _bind(run: Run) -> None:
    trace.bind(run.events)
    faults.set_faults(FAULTS.get(run.scenario))


def _instrument(scenario: str) -> Optional[dict]:
    if scenario == "issuer_decline":
        return {"id": "pi_visa_decline", "type": "card", "description": "Visa ••••0002"}
    return None


async def start_run(scenario: str, line_items: Optional[List[dict]] = None) -> Run:
    if scenario not in SCENARIOS:
        raise KeyError(scenario)
    run = Run(id=f"run_{uuid.uuid4().hex[:8]}", scenario=scenario, created=time.time())
    RUNS[run.id] = run
    while len(RUNS) > MAX_RUNS:
        RUNS.popitem(last=False)
    _bind(run)
    trace.note("agent", f"scenario: {SCENARIOS[scenario]['title']}", {"story": SCENARIOS[scenario]["story"]})
    run.agent = ShoppingAgent(instrument=_instrument(scenario))
    try:
        await run.agent.discover()
        run.checkout = await run.agent.create_checkout(line_items or DEFAULT_CART)
    except VerificationError as e:
        run.phase, run.outcome = "done", _outcome("blocked", e.code, e.message, run)
        return run
    run.display = run.agent.display(run.checkout)
    run.phase = "awaiting_approval"
    return run


def _first_failure(run: Run) -> Optional[str]:
    for ev in run.events:
        if ev["kind"] == "check" and ev["ok"] is False:
            return ev["src"]
    return None


def _outcome(result: str, code: Optional[str], message: str, run: Run, **extra) -> dict:
    return {"result": result, "code": code, "message": message,
            "stopped_by": None if result == "approved" else (_first_failure(run) or "agent"), **extra}


def _forge(agent: ShoppingAgent, checkout: dict) -> Mandates:
    """Attacker: sign mandates with a self-made key that claims the provider's kid."""
    rogue = SigningKey.generate("agent-provider-key-1")
    cm, pm = agent.mandate_contents(checkout)
    trace.note("agent", "ATTACK: agent self-signs mandates (no Trusted Surface)", ok=False)
    return Mandates(sdjwt.issue([cm], rogue, AGENT_PROVIDER_ID), sdjwt.issue([pm], rogue, AGENT_PROVIDER_ID),
                    pm["transaction_id"])


def _tamper_disclosure(presentation: str) -> str:
    jwt, disclosures = sdjwt.split(presentation)
    salt, mandate = json.loads(b64d(disclosures[0]))
    mandate["payment_amount"]["amount"] = 100
    forged = b64e(json.dumps([salt, mandate], separators=(",", ":"), ensure_ascii=False).encode())
    trace.note("agent", "ATTACK: agent edits Payment Mandate disclosure (amount -> 1.00)", ok=False)
    return f"{jwt}~{forged}~"


def _tamper_checkout(checkout: dict) -> dict:
    forged = copy.deepcopy(checkout)
    for li in forged["line_items"]:
        li["item"]["price"] //= 2
        for t in li["totals"]:
            t["amount"] //= 2
    for t in forged["totals"]:
        t["amount"] //= 2
    trace.note("agent", "ATTACK: agent halves prices in the checkout before user approval", ok=False)
    return forged


async def _respond(run: Run, resp) -> dict:
    body = resp.json()
    if resp.status_code < 400:
        return _outcome("approved", None, "order placed", run, order_id=body["order"]["id"],
                        payment_id=body["order"]["payment_id"],
                        receipts={"checkout": body["ap2"].get("checkout_receipt"),
                                  "payment": body["ap2"].get("payment_receipt")})
    err = body.get("error") or {}
    result = "declined" if (err.get("code") or "").startswith("issuer_declined") else "blocked"
    return _outcome(result, err.get("code"), err.get("message", ""), run)


async def finish_run(run_id: str, approved: bool) -> Run:
    run = RUNS[run_id]
    if run.phase != "awaiting_approval":
        return run
    _bind(run)
    s, agent = run.scenario, run.agent
    run.approved = approved = approved and s != "user_declines"
    agent.surface = TrustedSurface(user=lambda display: approved)
    try:
        checkout = _tamper_checkout(run.checkout) if s == "tampered_checkout" else run.checkout
        mandates = _forge(agent, checkout) if s == "bad_signature" else agent.request_mandates(checkout)
        credential = await agent.get_credential(mandates)
        if s == "tamper_disclosure":
            mandates = Mandates(mandates.checkout_mandate, _tamper_disclosure(mandates.payment_mandate),
                                mandates.transaction_id)
        body = agent.complete_body(mandates, credential)

        if s == "rogue_merchant":
            rogue = PartyClient("merchant")
            trace.note("merchant", "ATTACK: Rogue Electronics presents the token to the acquirer", ok=False)
            resp = await rogue.call("gateway", "POST", "/v1/payments/authorize", label="authorize (rogue merchant)",
                                    headers={"Authorization": "Bearer sk_test_rogue"}, json={
                                        "merchant_reference": "rogue-1",
                                        "amount": {"value": _total(checkout), "currency": "USD"},
                                        "checkout_jwt": agent.checkout_jwt(checkout),
                                        "payment_token": body["payment"]["instruments"][0]["credential"]["token"]})
            err = resp.json().get("error") or {}
            run.outcome = _outcome("blocked", err.get("code"), err.get("message", ""), run)
        else:
            if s == "missing_mandate":
                trace.note("agent", "ATTACK: agent omits ap2.checkout_mandate", ok=False)
                body.pop("ap2")
            resp = await agent.complete(checkout["id"], body)
            run.outcome = await _respond(run, resp)

            if s == "replay" and run.outcome["result"] == "approved":
                first = run.outcome
                trace.note("merchant", "ATTACK: same authorization re-submitted to the acquirer", ok=False)
                replay = await PartyClient("merchant").call(
                    "gateway", "POST", "/v1/payments/authorize", label="authorize (replay)",
                    headers={"Authorization": f"Bearer {MERCHANT_API_KEY}"}, json={
                        "merchant_reference": checkout["id"],
                        "amount": {"value": _total(checkout), "currency": "USD"},
                        "checkout_jwt": agent.checkout_jwt(checkout),
                        "payment_token": body["payment"]["instruments"][0]["credential"]["token"]})
                err = replay.json().get("error") or {}
                run.outcome = _outcome("blocked", err.get("code"), err.get("message", ""), run,
                                       first_attempt={"result": first["result"], "order_id": first.get("order_id")})
    except VerificationError as e:
        run.outcome = _outcome("blocked", e.code, e.message, run)
    run.phase = "done"
    return run


def _total(checkout: dict) -> int:
    return next(t["amount"] for t in checkout["totals"] if t["type"] == "total")


async def run_scenario(scenario: str, approved: bool = True, line_items: Optional[List[dict]] = None) -> Run:
    run = await start_run(scenario, line_items)
    if run.phase == "awaiting_approval":
        run = await finish_run(run.id, approved)
    return run


def matches_expectation(run: Run) -> bool:
    result, party, code = SCENARIOS[run.scenario]["expect"]
    o = run.outcome or {}
    return o.get("result") == result and o.get("stopped_by") == party and o.get("code") == code
