# Related work and what TaintGate adds

Based on the papers' abstracts and documentation as found in a web search in December 2026. This is **not** a patent search; complete the Google Patents, InPASS and Espacenet search before claiming novelty.

| System | What it does | Overlap with TaintGate | Where TaintGate differs |
|---|---|---|---|
| **CaMeL** (Debenedetti et al., Google DeepMind, 2025) | Separates control flow from data flow; a quarantined LLM extracts structured values; capability tags on every value; policies checked at tool-call time | Taint-like provenance; structured extraction from untrusted text; deterministic enforcement outside the model | CaMeL enforces with policy code in an interpreter. TaintGate removes the decryption key from the session, so a bug in the policy path does not release data. TaintGate's extractor is deterministic (no LLM) and charges a bit budget |
| **FIDES** (Costa et al., Microsoft, 2025) | Confidentiality and integrity labels, a deterministic policy engine, selective hiding and revealing of information | Labels that only get more restrictive; deterministic checks before tool calls; hiding untrusted content from the planner | Label checks are policy code. TaintGate binds trust level to key material and measures what happens when the check is broken (bug-injection results) |
| **Authenticated prompts / authenticated context** (2026) | Cryptographic provenance for prompts and hash-chained agent memory | Hash-chained tamper-evident state | Targets prompt and context integrity. TaintGate's chain records access decisions and feeds signed non-access receipts |
| **MAPL and signed attestations** (2026) | AI-native policy language; signed claims that operations were completed, used as policy inputs | Signed claims about agent behaviour | Attestations there prove something happened. TaintGate's receipts prove a session never held a key above a level, and every claim is recomputed from the log by an independent verifier |
| **Encrypted Prompt** (2025) | Signed permissions appended to the user prompt and checked before API calls | Cryptography used to bound agent permissions | Permissions are checked by the server; they are not enforced by withholding data keys |

## What TaintGate contributes
1. **Key-level enforcement of session trust.** A one-way ratchet (K2 → K1 → K0) means a tainted session cannot derive the Confidential key. The V3 read path contains no policy check at all. With the read check removed, the plain-lock design released above-trust plaintext in 10 of 15 attacks and the ratchet design in 0.
2. **Deterministic typed-schema declassification with an influence budget.** Typed fields (date, amount, fixed choice) from untrusted messages keep higher trust. Each field has a capacity in bits, charged against a 64-bit per-session budget. The extractor is a strict parser, not an LLM.
3. **Verifiable non-access receipts.** Signed claims of the form "this session never held a key above level L", independently checkable with `verify_receipt_cli.py` and a public key obtained out of band.

## Honest limits of the novelty claim
Taint tracking, information-flow control for agents, structured extraction, hash chains, honeytokens and signed attestations all exist. The contribution is the specific combination and the key-based enforcement point, not any single ingredient. The monitor still holds the master key, so the ratchet protects against bugs in the monitor's session code, not against a compromised monitor.
