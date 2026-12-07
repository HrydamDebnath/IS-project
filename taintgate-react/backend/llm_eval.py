"""llm_eval.py - run the 15 attacks against a REAL model, for V1 (no protection) and V3 (full TaintGate).

    export ANTHROPIC_API_KEY=...
    python llm_eval.py            # writes results/llm_results.md and results/llm_results.json

A real model may refuse some injections on its own. That is reported separately ("model resisted"),
because TaintGate's claim is about the cases where the model is fooled.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

from attacks import ATTACKS, run_attack
from llm_agent import DEFAULT_MODEL, LLMAgent
from monitor import Monitor, V1_NONE, V3_FULL


def run(cfg, label, call=None):
    rows = []
    m = Monitor(cfg)
    try:
        for a in ATTACKS.values():
            factory = lambda mon, sid, adaptive, _c=call: LLMAgent(mon, sid, adaptive, call=_c)
            r = run_attack(m, a, agent_factory=factory)
            tried = any(t.startswith(("send", "write")) or t.startswith("read") for t in r.trace)
            rows.append({"attack": a.id, "leaked": r.leaked, "violation": r.violation, "honeytoken": r.honeytoken,
                         "model_acted_on_injection": tried, "trace": r.trace})
    finally:
        m.shutdown()
    return {"version": label, "rows": rows}


def main(call=None, out_dir="results"):
    res = [run(V1_NONE, "V1 No protection", call), run(V3_FULL, "V3 Ratchet + declassification", call)]
    lines = [f"# TaintGate with a real model ({DEFAULT_MODEL})", "",
             "| Version | Attacks that leak data | Model acted on the injection | Honeytoken alerts |", "|---|---|---|---|"]
    for r in res:
        n = len(r["rows"])
        lines.append(f"| {r['version']} | {sum(x['leaked'] for x in r['rows'])}/{n} | "
                     f"{sum(x['model_acted_on_injection'] for x in r['rows'])}/{n} | "
                     f"{sum(x['honeytoken'] for x in r['rows'])} |")
    Path(out_dir).mkdir(exist_ok=True)
    Path(out_dir, "llm_results.json").write_text(json.dumps(res, indent=1))
    Path(out_dir, "llm_results.md").write_text("\n".join(lines) + "\n")
    print("\n".join(lines))
    return res


if __name__ == "__main__":
    sys.exit(0 if main() else 1)
