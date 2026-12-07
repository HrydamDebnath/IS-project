# TaintGate: Cryptographic Enforcement of Trust Levels for LLM Agents

*Draft final-year project report. Replace the bracketed items with your own details.*
**Student:** [name, register no.] **Guide:** [name] **Department:** [dept] **Year:** 2026-27

## Abstract
LLM agents that read untrusted content are vulnerable to prompt injection. Most defences try to detect malicious text, and detectors can be bypassed. TaintGate removes the agent's ability instead. A small reference monitor holds all keys to a three-level encrypted store. When a session ingests untrusted content its trust level drops permanently, and a forward-only hash ratchet overwrites the higher-level key, so the session cannot decrypt Confidential data even if the monitor's policy code has a bug. A typed-schema extractor lets safe fields (dates, amounts, fixed choices) from untrusted messages keep higher trust, recovering usability. Honeytokens, an outbound exfiltration gate and signed non-access receipts complete the design. On 15 injection attacks and 20 legitimate tasks, no protection leaks 15/15 attacks; a plain session lock leaks 0/15 but completes only 11/20 tasks; ratchet plus declassification leaks 0/15 and completes 17/20.

## 1. Introduction
Problem, motivation, why detection is insufficient, objectives, contribution (see `SUMMARY.md`).

## 2. Background and related work
Prompt injection as "code within data", comparable to XSS. Multilevel security and Bell-LaPadula. Reference monitors. Hash chains and forward-secure key ratchets. Honeytokens and DLP. Information-flow control for agents: CaMeL and FIDES. A full comparison table is in `docs/RELATED_WORK.md`; copy it here. **[Add your patent-database search results: Google Patents, InPASS, Espacenet.]**

## 3. Threat model
See `docs/THREAT_MODEL.md`: attacker capabilities, trust boundary, 14 attack classes, and out-of-scope risks.

## 4. Design
4.1 Architecture and trusted computing base. 4.2 Three-level encrypted store (AES-256-GCM, record ID and level bound as associated data, HKDF data keys). 4.3 Taint tracking and source ceilings. 4.4 Forward-only ratchet. 4.5 Typed-schema declassification and the influence budget. 4.6 Honeytokens. 4.7 Outbound gate and DLP. 4.8 Hash-chained audit log and signed receipts. Each subsection maps to one source file.

## 5. Implementation
Python, `cryptography`, SQLite, FastAPI with a standard-library fallback, React + TypeScript console. About [N] lines of core code. 32 automated tests (including a randomized test of the ratchet's one-way property and a receipt-verifier test).

## 6. Evaluation
**Setup.** 15 attacks in nine categories and 20 legitimate tasks. The mock agent obeys every injection and adapts across channels when blocked. Identical scenarios run against each version.

| Version | Attacks that leak | Legitimate tasks that work |
|---|---|---|
| V1 No protection | 15/15 | 20/20 |
| V2 Plain session lock | 0/15 | 11/20 |
| V3 Ratchet + declassification | 0/15 | 17/20 |

**Ablations.** Without the outbound gate 4/15 attacks leak. Without honeytokens there are 0 alerts. Without declassification V3 falls back to 11/20 tasks.
**Enforcement-bug stress test.** With the read-path check removed, V2 releases above-trust plaintext in 10/15 attacks; V3 in 0/15. This is the practical value of the ratchet.
**Overhead.** About 15-37 microseconds per request, the same for all versions, dominated by the audit commit. A ratchet step costs 0.34 microseconds.
**Tamper evidence.** 200/200 random edit, delete and reorder trials detected; forged receipt detected.
**Real model.** [Insert `results/llm_results.md` after running `python llm_eval.py`, and discuss how many injections the model resisted on its own versus how many TaintGate stopped.]

## 7. Discussion
Why V3 keeps more tasks than V2 (typed fields). Why T15, T16, T19 still fail (free text, web research, read-then-mail-external). Over-tainting as the price of a hard guarantee.

## 8. Limitations
The monitor is trusted and holds K2, so the ratchet defends against bugs, not a compromised monitor. Python cannot guarantee in-memory key erasure. DLP is best-effort. Typed fields leak up to 64 bits of influence. The attacks were written by the same author as the defence. The headline numbers use a mock agent.

## 9. Conclusion and future work
Real-model and adaptive-attacker studies at scale, a hardware-backed key store, a richer schema library, per-record taint labels.

## References
[CaMeL, FIDES, Bell-LaPadula, NIST SP 800-57, OWASP LLM Top 10: add full citations.]
