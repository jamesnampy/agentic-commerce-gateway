"""AP2 Merchant Payment Processor verification — the acquirer's checks before going to network.

Order matters: cheap structural checks first, replay last (so a rejected attempt
never burns the transaction_id).
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import List

from .. import trace
from ..ap2.mandates import PAYMENT_VCT, checkout_hash, verify_mandate
from ..crypto import jws
from ..crypto.sdjwt import presentation_hash
from ..errors import VerificationError
from ..world import agent_provider_trust, credential_provider_trust
from .boarding import BoardedMerchant
from .evidence import EvidenceStore


@dataclass
class VerifiedPayment:
    mandate: dict
    credential: dict
    transaction_id: str
    payment_mandate_hash: str
    agent_provider_id: str
    checks: List[dict] = field(default_factory=list)


def verify_authorization(merchant: BoardedMerchant, body: dict, now: float,
                         evidence: EvidenceStore) -> VerifiedPayment:
    checks: List[dict] = []

    def report(name, ok, detail="", code=None):
        checks.append({"check": name, "ok": ok, "detail": detail, "code": code})
        trace.check("gateway", name, ok, detail, code)

    def fail(name, code, message):
        report(name, False, message, code)
        err = VerificationError(code, message, name)
        err.checks = checks  # type: ignore[attr-defined]
        raise err

    token = body.get("payment_token") or {}
    pm = token.get("payment_mandate") or ""
    if not pm:
        fail("payment mandate present", "mandate_required", "payment_token.payment_mandate missing")

    # 1-3. Signature (trusted agent provider), disclosure integrity + vct, time window.
    try:
        mandate = verify_mandate(pm, agent_provider_trust(), PAYMENT_VCT, now, report)
    except VerificationError as e:
        e.checks = checks  # type: ignore[attr-defined]
        raise

    # 4. Mandate is bound to *this* checkout.
    tx = mandate.get("transaction_id")
    recomputed = checkout_hash(body.get("checkout_jwt") or "")
    if tx != recomputed:
        fail("transaction_id == sha256(checkout_jwt)", "mandate_scope_mismatch",
             "Payment Mandate is bound to a different checkout")
    report("transaction_id == sha256(checkout_jwt)", True, tx)

    # 5. Requested amount == what the user approved.
    amt = mandate["payment_amount"]
    req_amt = body.get("amount") or {}
    if (req_amt.get("value"), req_amt.get("currency")) != (amt["amount"], amt["currency"]):
        fail("auth amount == mandate payment_amount", "amount_mismatch",
             f"requested {req_amt.get('value')} {req_amt.get('currency')}, user approved {amt['amount']} {amt['currency']}")
    report("auth amount == mandate payment_amount", True, f"{amt['amount']} {amt['currency']}")

    # 6. Payee == the merchant boarded under this API key / MID.
    payee = mandate.get("payee") or {}
    if payee.get("id") != merchant.merchant_id or payee.get("website") != merchant.website:
        fail("mandate payee == boarded merchant", "payee_mismatch",
             f"mandate payee {payee.get('id')} ({payee.get('website')}) != boarded {merchant.merchant_id} (MID {merchant.mid})")
    report("mandate payee == boarded merchant", True, f"{merchant.merchant_id} / MID {merchant.mid}")

    # 7. Credential is CP-signed and scoped to this transaction.
    try:
        _, raw = jws.verify_compact(token.get("credential") or "", credential_provider_trust())
        cred = json.loads(raw)
    except (jws.JWSError, ValueError) as e:
        fail("credential signed by trusted credential provider", "invalid_credential", str(e))
    if cred.get("bound_transaction_id") != tx or cred.get("bound_amount") != amt \
            or cred.get("bound_payee_id") != payee.get("id"):
        fail("credential scoped to this transaction", "credential_scope_mismatch",
             "credential was issued for a different transaction, amount or payee")
    report("credential scoped to this transaction", True, f"{cred['brand']} token ••{cred['dpan'][-4:]}")

    # 8. One authorization per mandate.
    if evidence.seen(tx):
        fail("transaction_id not previously used", "replay_detected",
             "this Payment Mandate has already been presented")
    report("transaction_id not previously used", True)

    iss = json.loads(jws.b64d(pm.split("~")[0].split(".")[1])).get("iss", "")
    return VerifiedPayment(mandate=mandate, credential=cred, transaction_id=tx,
                           payment_mandate_hash=presentation_hash(pm), agent_provider_id=iss, checks=checks)
