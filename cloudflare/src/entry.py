"""Cloudflare Python Worker for the sandbox.

- Static pages (/demo, /trace, /static/*) are served by Workers Static Assets before this code runs.
- Everything else is forwarded to ONE Durable Object ("main"), which runs the unchanged FastAPI app
  in-process. A single instance keeps runs in memory between the demo's start and approve calls.
- When the Durable Object starts cold it replays all scenarios so the tracer is never empty.
"""
import json
from urllib.parse import urlparse

from workers import DurableObject, Response, WorkerEntrypoint


class Sandbox(DurableObject):
    def __init__(self, ctx, env):
        super().__init__(ctx, env)
        self._client = None

    async def _client_ready(self):
        if self._client is None:
            # Imported lazily: the sandbox generates keys at import, which needs request-time entropy.
            import httpx
            from acg.app import app
            from acg.scenarios import RUNS, SCENARIOS, run_scenario

            if not RUNS:
                for scenario in SCENARIOS:
                    await run_scenario(scenario)
            self._client = httpx.AsyncClient(transport=httpx.ASGITransport(app=app), base_url="http://acg.local")
        return self._client

    async def handle(self, method, path, body):
        client = await self._client_ready()
        headers = {"content-type": "application/json"} if body else None
        resp = await client.request(method, path, content=body or None, headers=headers)
        return json.dumps({
            "status": resp.status_code,
            "content_type": resp.headers.get("content-type", "application/json"),
            "body": resp.text,
        })


class Default(WorkerEntrypoint):
    async def fetch(self, request):
        url = urlparse(request.url)
        if url.path in ("", "/"):
            return Response("", status=302, headers={"Location": "/demo"})
        path = url.path + (f"?{url.query}" if url.query else "")
        body = await request.text() if request.method in ("POST", "PUT", "PATCH") else ""
        stub = self.env.SANDBOX.getByName("main")
        out = json.loads(await stub.handle(request.method, path, body))
        return Response(out["body"], status=out["status"], headers={"Content-Type": out["content_type"]})
