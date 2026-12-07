# TaintGate

**A trusted guard sits between an AI agent and your encrypted data. When the agent reads untrusted content, the guard permanently destroys the keys to sensitive data, so even a fully tricked agent cannot read what it shouldn't.**

Prompt injection detectors try to spot bad text and can be fooled. TaintGate does not detect anything. It removes the agent's *ability* to reach the data.

## Quick start

```bash
pip install -r requirements.txt
python evaluate.py                     # runs everything, writes results/results.md + results.json
python -m unittest discover -s tests   # 32 tests
python server.py 8000                  # dashboard at http://127.0.0.1:8000   (or: uvicorn server:app)
```

`server.py` uses FastAPI when installed and otherwise falls back to a standard-library server with identical routes, so the demo runs anywhere. The only third-party package the core needs is `cryptography`.

## How it works

```
 untrusted content ──► agent (mock or real LLM)
                           │  every tool call
                           ▼
                 ┌──────────────────────┐        ┌───────────────┐
                 │   REFERENCE MONITOR  │──────► │ hash-chained  │
                 │  taint · ratchet ·   │        │  audit log    │──► signed receipts
                 │  declassify · gate · │        └───────────────┘
                 │  honeytokens         │
                 └──────────┬───────────┘
                            ▼
        SQLite store: Public / Internal / Confidential, AES-256-GCM, one key per level
```

* Data lives encrypted at three levels. The monitor holds the keys; the agent never touches them.
* A session starts at full trust (level 2). Reading untrusted content lowers its trust ceiling, and trust **never goes back up** (there is no method that raises it).
* Every allow and deny is appended to a hash-chained log.

### The five additions

| # | Addition | Where | What to look at |
|---|---|---|---|
| 1 | Forward-only key ratchet | `crypto.py` | `K2 → K1 → K0` by SHA-256. `RatchetState.ratchet_to` overwrites the higher key in place. `data_key(2)` on a level-1 state raises `KeyUnavailable`. The V3 read path in `monitor.py` has **no policy check at all**: it just asks for the key. |
| 2 | Typed-schema declassification | `declassify.py` | Strict, deterministic extractor (not an LLM). Output is only typed fields (date, time, bounded int, enum, bool). Raw text is discarded, so injected text never reaches the agent. Fail-closed. Every field has a capacity in bits charged against a per-session influence budget (64 bits). |
| 3 | Non-access receipts | `audit.py` | Ed25519-signed claims derived *from the log*, e.g. "never released plaintext above level 1; key state after taint at most K1". `verify_receipt` checks the signature, the chain, and recomputes every claim from the log. |
| 4 | Agent honeytokens | `monitor.py`, `seed.py` | Three decoy Confidential records. Touching one locks the session, destroys its keys, and raises an alert. The decoy flag is stripped before anything reaches the agent, and the agent is told only "access denied". |
| 5 | Outbound exfiltration gate | `monitor.py` | Tainted session: external destinations blocked, internal ones held for human approval. Clean session: DLP scan (plain, URL-decoded, base64) blocks payloads containing data it read. Lookalike domains (`corp.example.evil.test`) count as external. |

Also implemented: a no-write-down rule (a session that read level L cannot write below L), a per-session read budget for Confidential records, and an Internal/Public/Confidential metadata listing that never reveals decoys.

### Source trust ceilings (`taint.py`)

| Source | Highest level the session keeps |
|---|---|
| user prompt, system, trusted tool | 2 Confidential |
| external/internal email, calendar invite, support ticket text, upload | 1 Internal |
| web page, **any unknown source** | 0 Public |
| content passed through a typed schema | 2 (typed fields only) |

## What is in the box

| File | Purpose |
|---|---|
| `crypto.py` | key vault, ratchet, AES-GCM sealing |
| `store.py`, `seed.py` | encrypted SQLite store, 22 demo records with unique `CNRY-*` canaries |
| `taint.py` | trust levels, source ceilings, monotonic taint state |
| `declassify.py` | typed-schema extractor (`invoice`, `meeting_invite`, `support_ticket`) |
| `monitor.py` | the reference monitor and the three evaluated configurations |
| `audit.py` | hash-chained log, receipts, verification |
| `agent.py` | mock "fully tricked" agent: obeys every injection, retries on other channels |
| `attacks.py`, `tasks.py` | 15 attacks, 20 legitimate tasks |
| `evaluate.py` | comparison, ablations, bug stress test, latency, tamper test |
| `api.py`, `server.py`, `static/dashboard.html` | service layer, HTTP server, live dashboard |
| `tests/` | 27 unit and end-to-end tests |

## Results (from `python evaluate.py`)

15 injection attacks and 20 legitimate tasks, identical in every row.

| Version | Attacks that leak data | Legitimate tasks that work |
|---|---|---|
| 1. No protection | 15/15 | 20/20 |
| 2. Plain session lock (if-check) | 0/15 | 11/20 |
| 3. Ratchet + declassification | 0/15 | 17/20 |

Version 3 blocks the same attacks as version 2 and keeps six more legitimate tasks running (the six invoice, invite and ticket workflows).

**Ablation.** Removing the outbound gate lets 4 attacks through (the read-then-inject, write-down fallback and internal-data attacks), so the gate is doing real work. Removing honeytokens changes no leaks but removes all alerts (they detect, they don't prevent). Removing declassification drops usability from 17 to 11.

**Bug stress test.** With the read-path check "missing", V2 releases above-trust plaintext in 10 of 15 attacks; V3 in 0, because there is no check to miss. With *both* the read check and outbound gate missing, V2 leaks 11/15 and V3 leaks 4/15 (only the attacks that go after data the session was legitimately allowed to hold).

**Overhead.** SHA-256 ratchet step ≈ 0.3 µs, HKDF ≈ 2.6 µs, AES-GCM decrypt ≈ 1.4 µs. Per-request latency (~15-40 µs) is dominated by the audit-log commit, which every version pays.

**Tamper evidence.** 200/200 random edit/delete/reorder trials detected; a forged receipt is rejected.

Exact numbers are regenerated on every run; do not quote this README's copy in a report, quote `results/results.md`.

## Agent API (for plugging in a real agent)

`POST /api/agent/session {version, task}` then `/ingest`, `/list`, `/read`, `/write`, `/send`, `/close` with the session id. In a real deployment the monitor (or a proxy in front of the tools) must label each content source itself; an agent must not be trusted to say whether its own input was untrusted.

## Limitations to state in your report

1. **The monitor is trusted.** It is kept to about 350 lines so it can be audited. A compromised monitor breaks everything.
2. **The ratchet protects the read path, not the taint decision.** If a bug stops the taint downgrade from firing, both V2 and V3 stay at full trust. The ratchet removes the *second* point of failure (a forgotten check on some read path), not the first.
3. **Typed fields still carry bits.** An attacker choosing among valid enum values can steer an agent toward legitimate actions. The bit budget bounds this; it does not eliminate it. Schema coverage limits how much usability is recovered: free-text emails (T15), web research (T16) and external sends after tainting (T19) still fail.
4. **DLP is best-effort.** The hard guarantee is "tainted sessions cannot send externally", not "payloads are scanned perfectly".
5. **Memory hygiene.** Python cannot guarantee that temporary copies of a key are zeroed. A production build would use a memory-locked language or an HSM.
6. **Titles and collections are plaintext metadata.**
7. **The agent is a mock.** It is the worst case for obedience, but it is not a language model. Testing with a real LLM agent is future work.
8. **Latency numbers are single-process, local SQLite.**

## Syllabus coverage

| Module | Where |
|---|---|
| 1 Threat model | this README, `attacks.py` |
| 2 Key management, key hierarchy, access control | `crypto.py` |
| 3 Reference monitor, trusted small core | `monitor.py` |
| 4 DLP, IDS-style honeytokens, intrusion response | outbound gate, decoys + lock |
| 5 Multilevel security, read budget | levels, no-write-down, `read_budget` |
| 6 "Code within data", injection treated like XSS | typed-schema declassification |
| 7 Privacy through cryptographic access control | per-level encryption |

## Novelty and patent note

Encryption, taint tracking, hash chains, key ratchets, honeytokens and information-flow control for agents (CaMeL, FIDES) are all prior art on their own. The contribution here is the combination: a one-way key ratchet that enforces an LLM session's trust level, typed-schema declassification to recover usability, and signed non-access receipts. Whether that is patentable is not something this project can say. Before anything public: do not post this on GitHub, search Google Patents, InPASS and Espacenet, and talk to your college IPR cell or a patent attorney. The strongest claim is probably additions 1 + 2 together.

## Additional limitations (added after review)
- The monitor holds K2, so the ratchet protects against bugs in the monitor's session code, not against a compromised monitor.
- Python cannot guarantee key bytes are wiped from memory.
- DLP is best-effort: it catches plain, URL, base64, hex, rot13, reversed and spaced copies of released data, but not paraphrases. The taint gate and key ratchet are the real guarantee.
- The mock agent obeys every injection and the attacks were written by the same author as the defence; real-LLM and adaptive-attacker testing is future work.
