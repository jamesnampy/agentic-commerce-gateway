"""CLI walkthrough.

  .venv/bin/python -m demo.run_demo                      # all scenarios, summary table
  .venv/bin/python -m demo.run_demo --scenario happy -v  # one scenario, every message and check
"""
from __future__ import annotations

import argparse
import asyncio
import sys

from acg.app import app  # noqa: F401  (wires inter-party HTTP)
from acg.scenarios import SCENARIOS, matches_expectation, run_scenario
from acg.trace import PARTY_LABELS

TTY = sys.stdout.isatty()


def c(text, code):
    return f"\033[{code}m{text}\033[0m" if TTY else text


def show(run, verbose):
    print(c(f"\n▶ {SCENARIOS[run.scenario]['title']}", "1") + f"  ({run.id})")
    print(f"  {SCENARIOS[run.scenario]['story']}")
    if verbose:
        for e in run.events:
            src = PARTY_LABELS[e["src"]].split(" (")[0]
            if e["kind"] == "request":
                print(f"  {e['seq']:>3}  {src} → {PARTY_LABELS[e['dst']].split(' (')[0]}: {e['label']}")
            elif e["kind"] == "response":
                continue
            elif e["kind"] == "check":
                mark = c("✓", "32") if e["ok"] else c("✗", "31")
                detail = (e.get("payload") or {}).get("detail", "")
                print(f"  {e['seq']:>3}    {mark} [{src}] {e['label']}" + (f" — {detail}" if detail and not e["ok"] else ""))
            else:
                print(f"  {e['seq']:>3}    • [{src}] {e['label']}")
    o = run.outcome
    colour = "32" if o["result"] == "approved" else "33" if o["result"] == "declined" else "31"
    who = "" if o["result"] == "approved" else f" by {PARTY_LABELS[o['stopped_by']]} · {o['code']}"
    print("  " + c(f"{o['result'].upper()}{who}", colour) + (f" — {o['message']}" if o["result"] != "approved" else
                                                          f" — order {o['order_id']}, payment {o['payment_id']}"))


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--scenario", choices=list(SCENARIOS), help="run one scenario (default: all)")
    ap.add_argument("-v", "--verbose", action="store_true", help="print every message and check")
    args = ap.parse_args()
    names = [args.scenario] if args.scenario else list(SCENARIOS)
    ok = True
    for name in names:
        run = await run_scenario(name)
        show(run, args.verbose or bool(args.scenario))
        if not matches_expectation(run):
            ok = False
            print(c("  ⚠ outcome differs from the scenario's expectation", "31"))
    print("\nVisual version: .venv/bin/uvicorn acg.app:app --port 8000, then open http://localhost:8000/demo\n")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
