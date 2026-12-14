"""End-to-end: every scenario is stopped by the expected party with the expected code."""
import json

import pytest

from acg.crypto import jws
from acg.crypto.keys import KeyRing
from acg.crypto.sdjwt import presentation_hash
from acg.gateway.evidence import STORE
from acg.scenarios import SCENARIOS, run_scenario
from acg.world import GATEWAY_KEY, MERCHANT_KEY

from conftest import run


@pytest.mark.parametrize("scenario", list(SCENARIOS))
def test_scenario_outcome(scenario):
    r = run(run_scenario(scenario))
    expected = dict(zip(("result", "stopped_by", "code"), SCENARIOS[scenario]["expect"]))
    actual = {k: r.outcome.get(k) for k in expected}
    assert actual == expected, r.outcome


def test_happy_path_receipts_and_evidence_chain():
    r = run(run_scenario("happy"))
    receipts = r.outcome["receipts"]
    _, cr = jws.verify_compact(receipts["checkout"], KeyRing([MERCHANT_KEY.public_jwk()]))
    _, pr = jws.verify_compact(receipts["payment"], KeyRing([GATEWAY_KEY.public_jwk()]))
    cr, pr = json.loads(cr), json.loads(pr)
    assert cr["status"] == "Success" and cr["order_id"] == r.outcome["order_id"]
    assert pr["status"] == "Success" and pr["payment_id"] == r.outcome["payment_id"]

    rec = STORE.by_payment(r.outcome["payment_id"])
    # Evidence chain: receipt.reference -> payment mandate; mandate.transaction_id -> checkout_jwt
    assert pr["reference"] == presentation_hash(rec["payment_mandate"])
    assert rec["network"]["request"]["agentic_data"]["payment_mandate_hash"] == pr["reference"]
    assert rec["network"]["response"]["DE39"] == "00"
    assert rec["network"]["request"]["DE2"].startswith("489537******")  # DPAN masked at rest


def test_user_declines_signs_nothing():
    r = run(run_scenario("happy", approved=False))
    assert r.outcome["code"] == "user_declined"
    assert not any(e["label"].startswith("Agent Provider signs") for e in r.events)
    assert not any(e["kind"] == "request" and e["dst"] in ("cp", "gateway") for e in r.events)
