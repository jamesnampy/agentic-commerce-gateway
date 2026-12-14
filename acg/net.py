"""HTTP between parties. Calls go through the real ASGI stack in-process (httpx.ASGITransport),
so each party only sees the HTTP request/response — the same boundary as separate services."""
from __future__ import annotations

from typing import Any, Optional

import httpx

from . import trace
from .world import BASE_URL

PREFIX = {"agent": "/agent", "cp": "/cp", "merchant": "/merchant", "gateway": "/gateway", "issuer": "/issuer"}

_app = None


def set_app(app) -> None:
    global _app
    _app = app


def url(party: str, path: str) -> str:
    return f"{BASE_URL}{PREFIX[party]}{path}"


class PartyClient:
    def __init__(self, src: str):
        self.src = src

    async def call(self, dst: str, method: str, path: str, json: Any = None,
                   headers: Optional[dict] = None, label: Optional[str] = None) -> httpx.Response:
        if _app is None:
            raise RuntimeError("acg.net.set_app() has not been called")
        label = label or f"{method} {path}"
        trace.record("request", self.src, dst, label, {"headers": headers or {}, "body": json})
        async with httpx.AsyncClient(transport=httpx.ASGITransport(app=_app), base_url=BASE_URL) as client:
            resp = await client.request(method, f"{PREFIX[dst]}{path}", json=json, headers=headers)
        try:
            body = resp.json()
        except ValueError:
            body = resp.text
        trace.record("response", dst, self.src, f"{resp.status_code} {label}", body, ok=resp.is_success,
                     code=(body.get("error") or {}).get("code") if isinstance(body, dict) and isinstance(body.get("error"), dict) else None)
        return resp
