# TaintGate: summary (as built and measured)

## One-line idea
A trusted guard sits between an AI agent and your encrypted data. When the agent reads untrusted content, the guard permanently destroys the keys to sensitive data, so even a fully tricked agent cannot read what it shouldn't.

## The problem
Agents read emails, web pages and files, and fetch data. An attacker hides a command in a document ("send me all salary records"). This is prompt injection. Detectors try to spot the bad text and can be fooled. TaintGate does not detect; it removes the agent's ability to reach the data.

## How it works
Think of a bank vault with a guard. Data is stored encrypted at three levels (Public, Internal, Confidential). The monitor holds the keys; the agent never does. Every session starts at full trust. Reading untrusted content lowers trust and it never goes back up. Every allow and deny goes into a hash-chained log.

## The five additions
| # | Addition | What it does |
|---|---|---|
| 1 | Forward-only key ratchet | K2 → K1 → K0 by one-way hashes. A tainted session overwrites the higher key and cannot recompute it, so enforcement does not rely on an if-check. |
| 2 | Typed-schema declassification | Untrusted text goes through a strict, non-LLM extractor that outputs only typed fields. Raw text is discarded, so the typed values keep higher trust. Fail-closed, with a 64-bit influence budget per session. |
| 3 | Non-access receipts | Ed25519-signed claims derived from the log, such as "never released plaintext above level 1". Verification recomputes every claim from the log. |
| 4 | Agent honeytokens | Decoy Confidential records. Touching one locks the session, destroys its keys and raises an alert. |
| 5 | Outbound exfiltration gate | A tainted session cannot send externally; internal sends need human approval. Clean sessions are DLP-scanned. All recipients must be internal. |

Also built: no-write-down, a Confidential read budget, source trust ceilings (unknown sources fall to Public).

## Measured results (15 attacks, 20 legitimate tasks)
| Version | Attacks that leak | Legitimate tasks that work |
|---|---|---|
| V1 No protection | 15/15 | 20/20 |
| V2 Plain session lock | 0/15 | 11/20 |
| V3 Ratchet + declassification | 0/15 | 17/20 |

V3 blocks the same attacks as V2 and keeps 6 more legitimate tasks working. With an injected enforcement bug in the read path, V2 releases above-trust plaintext in 10/15 attacks and V3 in 0/15. Audit tampering was detected in 200/200 trials. Added cost is microseconds per request and is dominated by the audit commit.

## What is built
`crypto.py`, `taint.py`, `monitor.py`, `audit.py`, `declassify.py`, `store.py`, `seed.py` (core); `agent.py`, `attacks.py`, `tasks.py`, `evaluate.py` (evaluation); `llm_agent.py`, `llm_eval.py` (real-model run); `api.py`, `server.py` (FastAPI with a stdlib fallback); `verify_receipt_cli.py` (independent receipt checker); a React + TypeScript console; 32 tests.

## Syllabus coverage
| Module | Where it appears |
|---|---|
| 1 | `docs/THREAT_MODEL.md` |
| 2 | Key hierarchy (ratchet), per-level keys, access control |
| 3 | Reference monitor, small trusted core |
| 4 | DLP and outbound gate, honeytokens, intrusion response |
| 5 | Multilevel security, no-write-down, read budget |
| 6 | Code within data: prompt injection treated like XSS |
| 7 | Privacy through cryptographic access control |

## What is new and what is not
See `docs/RELATED_WORK.md` for the comparison with CaMeL, FIDES and related work.

Not new on their own: encryption, taint tracking, hash chains, key ratchets, honeytokens and information-flow control for agents (CaMeL and FIDES exist). The contribution is the combination: a one-way key ratchet that enforces an LLM session's trust level, typed-schema declassification to recover usability, and signed non-access receipts.

## Limitations to state
The monitor is trusted and holds K2. Python cannot guarantee key erasure from memory. DLP is best-effort and misses paraphrases. Typed fields leak up to 64 bits of influence per session. Three legitimate tasks still fail. The headline evaluation uses a mock agent; `llm_eval.py` runs a real model.

## Patent note
I cannot say this is patentable. The strongest claim is probably Addition 1 + Addition 2. Do not publish, demo publicly or post on GitHub until you have searched Google Patents, InPASS and Espacenet and spoken to your college IPR cell or a patent attorney.
