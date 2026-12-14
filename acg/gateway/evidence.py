"""Evidence store: everything needed to reconstruct who authorized what, keyed by AP2 transaction_id.

Serves replay protection (one authorization per transaction_id), dispute evidence
(mandate + checkout JWT + receipts) and reconciliation (payment id <-> network ids).
In-memory for the sandbox.
"""
from __future__ import annotations

import threading
from typing import Dict, Optional


class EvidenceStore:
    def __init__(self):
        self._by_tx: Dict[str, dict] = {}
        self._by_payment: Dict[str, str] = {}
        self._lock = threading.Lock()

    def reserve(self, transaction_id: str, payment_id: str, merchant_id: str) -> bool:
        """Atomically claim a transaction_id. False if already used (replay)."""
        with self._lock:
            if transaction_id in self._by_tx:
                return False
            self._by_tx[transaction_id] = {"payment_id": payment_id, "merchant_id": merchant_id, "status": "pending"}
            self._by_payment[payment_id] = transaction_id
            return True

    def seen(self, transaction_id: str) -> bool:
        return transaction_id in self._by_tx

    def complete(self, transaction_id: str, record: dict) -> None:
        with self._lock:
            self._by_tx[transaction_id].update(record)

    def by_transaction(self, transaction_id: str) -> Optional[dict]:
        return self._by_tx.get(transaction_id)

    def by_payment(self, payment_id: str) -> Optional[dict]:
        tx = self._by_payment.get(payment_id)
        return self._by_tx.get(tx) if tx else None


STORE = EvidenceStore()
