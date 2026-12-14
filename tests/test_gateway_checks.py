"""Each of the gateway's 8 AP2 checks, exercised directly against the abstract API."""
import copy
import json
import time

from acg.crypto import sdjwt
from acg.crypto.b64 import b64d, b64e
from acg.crypto.keys import SigningKey
from acg.world import AGENT_PROVIDER_ID, AGENT_PROVIDER_KEY

from conftest import gateway_authorize, prepare_authorization, run


def code_of(resp):
    return resp.json().get("error", {}).get("code")


def _pm_content(pres):
    return sdjwt.decode_disclosure(sdjwt.split(pres)[1][0])[1]


def test_approves_untampered(prepared):
    _, _, _, body = prepared
    resp = run(gateway_authorize(body))
    assert resp.status_code == 200 and resp.json()["status"] == "approved"
    assert all(c["ok"] for c in resp.json()["checks"]) and len(resp.json()["checks"]) == 8


def test_1_signature_from_untrusted_key(prepared):
    _, _, _, body = prepared
    rogue = SigningKey.generate(AGENT_PROVIDER_KEY.kid)
    body["payment_token"]["payment_mandate"] = sdjwt.issue(
        [_pm_content(body["payment_token"]["payment_mandate"])], rogue, AGENT_PROVIDER_ID)
    assert code_of(run(gateway_authorize(body))) == "mandate_invalid_signature"


def test_2_disclosure_tampered(prepared):
    _, _, _, body = prepared
    jwt, discs = sdjwt.split(body["payment_token"]["payment_mandate"])
    salt, m = json.loads(b64d(discs[0]))
    m["payee"]["id"] = "merchant_rogue"
    body["payment_token"]["payment_mandate"] = f"{jwt}~{b64e(json.dumps([salt, m]).encode())}~"
    assert code_of(run(gateway_authorize(body))) == "invalid_credential"


def test_3_expired(prepared):
    _, _, _, body = prepared
    m = _pm_content(body["payment_token"]["payment_mandate"])
    m["iat"], m["exp"] = int(time.time()) - 7200, int(time.time()) - 3600
    body["payment_token"]["payment_mandate"] = sdjwt.issue([m], AGENT_PROVIDER_KEY, AGENT_PROVIDER_ID)
    assert code_of(run(gateway_authorize(body))) == "mandate_expired"


def test_4_bound_to_other_checkout(prepared):
    _, _, _, body = prepared
    _, _, _, other = run(prepare_authorization())
    body["checkout_jwt"] = other["checkout_jwt"]
    assert code_of(run(gateway_authorize(body))) == "mandate_scope_mismatch"


def test_5_amount_mismatch(prepared):
    _, _, _, body = prepared
    body["amount"]["value"] += 1
    assert code_of(run(gateway_authorize(body))) == "amount_mismatch"


def test_6_payee_not_boarded_merchant(prepared):
    _, _, _, body = prepared
    assert code_of(run(gateway_authorize(body, api_key="sk_test_rogue"))) == "payee_mismatch"


def test_7_credential_from_other_transaction(prepared):
    _, _, _, body = prepared
    _, _, _, other = run(prepare_authorization())
    body["payment_token"]["credential"] = other["payment_token"]["credential"]
    assert code_of(run(gateway_authorize(body))) == "credential_scope_mismatch"


def test_7b_credential_not_signed_by_cp(prepared):
    _, _, _, body = prepared
    h, p, s = body["payment_token"]["credential"].split(".")
    claims = json.loads(b64d(p))
    claims["bound_amount"]["amount"] = 1
    body["payment_token"]["credential"] = f"{h}.{b64e(json.dumps(claims).encode())}.{s}"
    assert code_of(run(gateway_authorize(body))) == "invalid_credential"


def test_8_replay(prepared):
    _, _, _, body = prepared
    assert run(gateway_authorize(copy.deepcopy(body))).json()["status"] == "approved"
    assert code_of(run(gateway_authorize(body))) == "replay_detected"


def test_rejected_attempt_does_not_burn_mandate(prepared):
    _, _, _, body = prepared
    bad = copy.deepcopy(body)
    bad["amount"]["value"] += 1
    assert code_of(run(gateway_authorize(bad))) == "amount_mismatch"
    assert run(gateway_authorize(body)).json()["status"] == "approved"


def test_unknown_api_key(prepared):
    _, _, _, body = prepared
    assert run(gateway_authorize(body, api_key="sk_nope")).status_code == 401


def test_evidence_is_merchant_scoped(prepared):
    import httpx
    from acg.app import app
    _, _, _, body = prepared
    tx = run(gateway_authorize(body)).json()["ap2_transaction_id"]

    async def get(key):
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://acg.local") as c:
            return await c.get(f"/gateway/v1/evidence/{tx}", headers={"Authorization": f"Bearer {key}"})
    assert run(get("sk_test_baseline")).status_code == 200
    assert run(get("sk_test_rogue")).status_code == 404
