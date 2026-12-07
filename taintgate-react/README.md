# TaintGate

A trusted guard sits between an AI agent and your encrypted data. When the agent reads untrusted content, the guard permanently destroys the keys to sensitive data, so even a fully tricked agent cannot read what it shouldn't.

This repository has two parts:

| Folder | What it is |
|---|---|
| `backend/` | The Python reference monitor, attack and task suites, evaluation harness and JSON API (unchanged from the original project). |
| `frontend/` | A React + TypeScript console built with Vite. It replaces the old single-file `dashboard.html`. |
| `docs/` | The original backend README (`BACKEND.md`) and the evaluation results (`results.md`). |

## Quick start

**1. Start the API**

```bash
cd backend
pip install -r requirements.txt
python server.py 8000
```

**2a. Develop the console** (hot reload, proxies `/api` to port 8000)

```bash
cd frontend
npm install
npm run dev          # http://localhost:5173
```

**2b. Or build it and let Python serve it**

```bash
cd frontend
npm install
npm run build        # writes frontend/dist
cd ../backend && python server.py 8000   # http://127.0.0.1:8000
```

Backend tests and the full evaluation:

```bash
cd backend
python -m unittest discover -s tests     # 32 tests
python evaluate.py                       # regenerates results/results.json
```

## What the console does

- **Simulator.** Pick a protection version (no protection, plain session lock, ratchet + declassification), then run any of the 15 attacks or 20 legitimate tasks. The key ladder shows which keys the session still holds as each audit event plays back, with a plain-language feed, an outcome banner and the signed non-access receipt.
- **Audit chain.** Live hash-chained log. Tamper with a row in the database, then verify to see the chain break at the exact entry.
- **Measured results.** Comparison, ablation, bug-injection, overhead and tamper-evidence tables loaded from `/api/results`, plus the legitimate tasks that still fail.
- **How it works.** The five mechanisms, source trust ceilings and the limitations to state in a report.

## Frontend structure

```
frontend/src
├── api/          typed fetch client and response types
├── hooks/        useSimulator (all state and playback), useReducedMotion
├── lib/          constants and describe.ts (audit event → sentence, key ladder replay)
├── components/   Header, ScenarioList, KeyLadder, EventFeed, OutcomeBanner, ReceiptCard, AuditChain, ErrorBar
├── pages/        Simulator, Results, About
└── styles/       global.css (design tokens at the top)
```

The key ladder is a pure function of the audit events revealed so far (`deriveLadder`), so playback is just a step counter. The only runtime dependencies are `react` and `react-dom`.

Run against a real model (needs `ANTHROPIC_API_KEY` and network):

```bash
cd backend && python llm_eval.py         # writes results/llm_results.md
```

Check a receipt independently: `python verify_receipt_cli.py receipt.json audit.db --pubkey <base64>`

Documents: `docs/RELATED_WORK.md`, `docs/THREAT_MODEL.md`, `docs/SUMMARY.md`, `docs/REPORT.md` (draft report), `docs/BACKEND.md`.

## Notes

- The agent in the evaluation is a mock that obeys every injection. See the limitations in `docs/BACKEND.md` before quoting any result.
- `docs/BACKEND.md` still contains the original patent note; read it before publishing the code anywhere.
