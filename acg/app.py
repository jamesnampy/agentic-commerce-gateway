"""Root ASGI app: mounts every party, serves the demo + trace pages and the run API.

  /demo   storefront + Trusted Surface (a person approves the cart)
  /trace  swimlane view of any run (?run=<id>)
  /api/*  run orchestration used by both pages
"""
from __future__ import annotations

from pathlib import Path
from typing import List, Optional

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from . import net, trace
from .gateway import api as gateway
from .parties import agent, credential_provider, issuer, merchant
from .scenarios import RUNS, SCENARIOS, finish_run, run_scenario, start_run

WEB = Path(__file__).resolve().parent.parent / "web"

app = FastAPI(title="Agentic Commerce Gateway Sandbox")


class StartRun(BaseModel):
    scenario: str = "happy"
    line_items: Optional[List[dict]] = None


class Decision(BaseModel):
    approved: bool


@app.get("/", include_in_schema=False)
async def root():
    return RedirectResponse("/demo")


@app.get("/demo", include_in_schema=False)
async def demo_page():
    return FileResponse(WEB / "demo.html")


@app.get("/trace", include_in_schema=False)
async def trace_page():
    return FileResponse(WEB / "trace.html")


@app.get("/api/meta")
async def meta():
    return {
        "parties": [{"id": p, "label": trace.PARTY_LABELS[p]} for p in trace.PARTIES],
        "scenarios": [{"id": k, "title": v["title"], "story": v["story"], "attacker": v["attacker"],
                       "expect": {"result": v["expect"][0], "stopped_by": v["expect"][1], "code": v["expect"][2]}}
                      for k, v in SCENARIOS.items()],
        "catalog": [{"id": k, **v} for k, v in merchant.CATALOG.items()],
    }


@app.post("/api/runs")
async def create_run(req: StartRun):
    if req.scenario not in SCENARIOS:
        raise HTTPException(404, "unknown scenario")
    return (await start_run(req.scenario, req.line_items)).full()


@app.post("/api/runs/{run_id}/decision")
async def decide(run_id: str, req: Decision):
    if run_id not in RUNS:
        raise HTTPException(404, "unknown run")
    return (await finish_run(run_id, req.approved)).full()


@app.post("/api/runs/auto/{scenario}")
async def auto_run(scenario: str):
    if scenario not in SCENARIOS:
        raise HTTPException(404, "unknown scenario")
    return (await run_scenario(scenario)).full()


@app.get("/api/runs")
async def list_runs():
    return [r.summary() for r in reversed(list(RUNS.values()))]


@app.get("/api/runs/{run_id}")
async def get_run(run_id: str):
    if run_id not in RUNS:
        raise HTTPException(404, "unknown run")
    return RUNS[run_id].full()


if WEB.is_dir():  # absent on Cloudflare, where the pages are served as static assets
    app.mount("/static", StaticFiles(directory=WEB), name="static")
app.mount("/agent", agent.app)
app.mount("/cp", credential_provider.app)
app.mount("/merchant", merchant.app)
app.mount("/gateway", gateway.app)
app.mount("/issuer", issuer.app)

net.set_app(app)
