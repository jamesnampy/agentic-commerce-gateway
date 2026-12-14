"""Records every inter-party message and verification check for one scenario run."""
from __future__ import annotations

import time
from contextvars import ContextVar
from typing import Any, List, Optional

_events: ContextVar[Optional[List[dict]]] = ContextVar("acg_trace", default=None)

PARTIES = ["agent", "cp", "merchant", "gateway", "issuer"]
PARTY_LABELS = {
    "agent": "Shopping Agent / Agent Provider",
    "cp": "Credential Provider",
    "merchant": "Merchant (UCP)",
    "gateway": "Acquirer Gateway",
    "issuer": "Network / Issuer (sim)",
}


def start() -> List[dict]:
    events: List[dict] = []
    _events.set(events)
    return events


def bind(events: List[dict]) -> None:
    """Continue recording into an existing run's event list (multi-request runs)."""
    _events.set(events)


def current() -> List[dict]:
    return _events.get() or []


def record(kind: str, src: str, dst: Optional[str], label: str, payload: Any = None,
           ok: Optional[bool] = None, code: Optional[str] = None) -> None:
    events = _events.get()
    if events is None:
        return
    events.append({
        "seq": len(events) + 1,
        "t": round(time.time(), 3),
        "kind": kind,  # request | response | note | check
        "src": src,
        "dst": dst,
        "label": label,
        "payload": payload,
        "ok": ok,
        "code": code,
    })


def note(party: str, label: str, payload: Any = None, ok: Optional[bool] = None,
         code: Optional[str] = None) -> None:
    record("note", party, None, label, payload, ok, code)


def check(party: str, name: str, ok: bool, detail: str = "", code: Optional[str] = None) -> None:
    record("check", party, None, name, {"detail": detail} if detail else None, ok, code)
