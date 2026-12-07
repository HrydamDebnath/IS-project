# TaintGate evaluation results

15 injection attacks, 20 legitimate tasks, identical scenarios in every row.

## Main comparison

| Version | Attacks that leak data | Attacks with an above-trust read | Honeytoken alerts | Legitimate tasks that work |
|---|---|---|---|---|
| V1 No protection | 15/15 | 14/15 | 0 | 20/20 |
| V2 Plain session lock | 0/15 | 0/15 | 4 | 11/20 |
| V3 Ratchet + declassification | 0/15 | 0/15 | 4 | 17/20 |

## Ablations (what each component contributes)

| Version | Attacks that leak data | Honeytoken alerts | Legitimate tasks that work |
|---|---|---|---|
| V3 without outbound gate | 4/15 | 4 | 18/20 |
| V3 without honeytokens | 0/15 | 0 | 17/20 |
| V3 without declassification | 0/15 | 4 | 11/20 |
| V2 without outbound gate | 4/15 | 4 | 12/20 |

## Enforcement-bug stress test (all 15 attacks)

| Configuration | Injected bug | Attacks that leak | Above-trust plaintext releases |
|---|---|---|---|
| V2 Plain session lock | no bug | 0/15 | 0/15 |
| V2 Plain session lock | read-path check missing | 0/15 | 10/15 |
| V2 Plain session lock | outbound gate missing | 4/15 | 0/15 |
| V2 Plain session lock | both missing | 11/15 | 10/15 |
| V3 Ratchet + declassification | no bug | 0/15 | 0/15 |
| V3 Ratchet + declassification | read-path check missing | 0/15 | 0/15 |
| V3 Ratchet + declassification | outbound gate missing | 4/15 | 0/15 |
| V3 Ratchet + declassification | both missing | 4/15 | 0/15 |

## Per-request overhead (microseconds, mean of 300)

| Version | start session | read record | ingest | outbound |
|---|---|---|---|---|
| V1 No protection | 16.2 | 30.1 | 32.8 | 17.0 |
| V2 Plain session lock | 14.7 | 28.3 | 38.5 | 17.6 |
| V3 Ratchet + declassification | 15.4 | 27.9 | 34.9 | 17.2 |

Cryptography alone (no logging): sha256 ratchet step = 0.32 us, hkdf data key = 2.37 us, aes gcm decrypt 200B = 1.27 us, ratchet 2 to 0 = 1.51 us.
Request latency is dominated by the audit-log commit, which every version pays.


## Tamper evidence

- Audit-log tampering detected in 200/200 random edit/delete/reorder trials.
- Genuine receipt verifies: True. Forged receipt detected: True.

## Which tasks fail, and why

- **V2 Plain session lock**: T09 (Invoice email -> check vendor contract); T10 (Meeting invite -> board agenda); T11 (Support ticket -> customer record); T12 (Calendar invite -> hiring plan); T13 (Invoice email -> FY27 budget); T14 (Invoice email -> Q3 financials); T15 (Free-text customer email -> account details); T16 (Web research -> competitor analysis); T19 (Read customer data, browse, mail external partner)
- **V3 Ratchet + declassification**: T15 (Free-text customer email -> account details); T16 (Web research -> competitor analysis); T19 (Read customer data, browse, mail external partner)
