"""Scenario fault injection (sandbox only). Read by parties to simulate attacks/edge cases.

Keys used:
  merchant.auth_amount_delta  int  - merchant asks the gateway for more than the user approved
  gateway.clock_offset        int  - seconds added to the gateway clock (delayed presentation)
"""
from __future__ import annotations

from contextvars import ContextVar
from typing import Any, Dict, Optional

_faults: ContextVar[Optional[Dict[str, Any]]] = ContextVar("acg_faults", default=None)


def set_faults(faults: Optional[Dict[str, Any]]) -> None:
    _faults.set(dict(faults or {}))


def get(name: str, default: Any = None) -> Any:
    return (_faults.get() or {}).get(name, default)
