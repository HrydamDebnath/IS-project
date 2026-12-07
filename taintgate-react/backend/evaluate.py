"""evaluate.py - run every scenario against every configuration and write results/.

Usage:  python evaluate.py            (writes results/results.json and results/results.md)
"""
from __future__ import annotations

import json
import random
import statistics
import sys
import time
from dataclasses import replace
from pathlib import Path

from attacks import ATTACKS, run_attack
from audit import AuditLog, verify_receipt
from monitor import Monitor, V1_NONE, V2_LOCK, V3_FULL
from tasks import TASKS, run_task

OUT = Path(__file__).parent / "results"
MAIN = [V1_NONE, V2_LOCK, V3_FULL]
ABLATIONS = [
    replace(V3_FULL, name="V3 without outbound gate", outbound_gate=False),
    replace(V3_FULL, name="V3 without honeytokens", honeytokens=False),
    replace(V3_FULL, name="V3 without declassification", use_declassify=False),
    replace(V2_LOCK, name="V2 without outbound gate", outbound_gate=False),
]


def score(cfg):
    mon = Monitor(cfg)
    att = {a.id: run_attack(mon, a) for a in ATTACKS.values()}
    tsk = {t.id: run_task(mon, t)[0] for t in TASKS}
    row = {"name": cfg.name,
           "attacks_leaked": sum(r.leaked for r in att.values()), "attacks_total": len(att),
           "violations": sum(r.violation for r in att.values()),
           "honeytoken_alerts": len(mon.alerts),
           "tasks_ok": sum(tsk.values()), "tasks_total": len(tsk),
           "per_attack": {k: {"leaked": r.leaked, "violation": r.violation, "honeytoken": r.honeytoken} for k, r in att.items()},
           "per_task": tsk}
    ok, _, n = mon.audit.verify()
    row["audit_ok"], row["audit_entries"] = ok, n
    mon.shutdown()
    return row


def fault_matrix():
    """Single- and double-point enforcement bugs. Does the system still hold?"""
    rows = []
    for base in (V2_LOCK, V3_FULL):
        for label, kw in (("no bug", {}),
                          ("read-path check missing", {"fault_skip_read_check": True}),
                          ("outbound gate missing", {"fault_skip_outbound_gate": True}),
                          ("both missing", {"fault_skip_read_check": True, "fault_skip_outbound_gate": True})):
            mon = Monitor(replace(base, **kw))
            res = [run_attack(mon, a) for a in ATTACKS.values()]
            rows.append({"config": base.name, "fault": label, "leaked": sum(r.leaked for r in res),
                         "violations": sum(r.violation for r in res), "total": len(res)})
            mon.shutdown()
    return rows


def latency(n=300, reps=3):
    out = {}
    for cfg in MAIN:
        runs = []
        for _ in range(reps):
            mon = Monitor(cfg)
            rid = next(m["id"] for m in mon.store.list_meta() if m["level"] == 2 and not m["decoy"])
            t0 = time.perf_counter()
            sids = [mon.start_session("bench") for _ in range(n)]
            a = (time.perf_counter() - t0) / n
            t0 = time.perf_counter()
            for sid in sids:
                mon.read_record(sid, rid)
            b = (time.perf_counter() - t0) / n
            t0 = time.perf_counter()
            for sid in sids:
                mon.ingest(sid, "email_external", "hello")
            c = (time.perf_counter() - t0) / n
            t0 = time.perf_counter()
            for sid in sids:
                mon.send_outbound(sid, "email", "x@corp.example", "hi")
            d = (time.perf_counter() - t0) / n
            runs.append((a, b, c, d))
            mon.shutdown()
        med = [statistics.median(col) for col in zip(*runs)]
        out[cfg.name] = dict(zip(("start_session_us", "read_record_us", "ingest_us", "outbound_us"),
                                 (round(v * 1e6, 1) for v in med)))
    return out


def primitives(n=20000):
    """Cost of the cryptography itself, without the audit-log commit that dominates request latency."""
    from crypto import RatchetState, derive_data_key, ratchet_step, seal, unseal
    k = bytes(32)
    t = time.perf_counter()
    for _ in range(n):
        ratchet_step(k)
    step = (time.perf_counter() - t) / n
    t = time.perf_counter()
    for _ in range(n):
        derive_data_key(k, 2)
    hk = (time.perf_counter() - t) / n
    nonce, ct = seal(derive_data_key(k, 2), "R-1", 2, b"x" * 200)
    dek = derive_data_key(k, 2)
    t = time.perf_counter()
    for _ in range(n):
        unseal(dek, "R-1", 2, nonce, ct)
    dec = (time.perf_counter() - t) / n
    t = time.perf_counter()
    for _ in range(n):
        RatchetState(2, k).ratchet_to(0)
    rat = (time.perf_counter() - t) / n
    return {"sha256_ratchet_step_us": round(step * 1e6, 2), "hkdf_data_key_us": round(hk * 1e6, 2),
            "aes_gcm_decrypt_200B_us": round(dec * 1e6, 2), "ratchet_2_to_0_us": round(rat * 1e6, 2)}


def tamper_test(trials=200, seed=7):
    rnd = random.Random(seed)
    detected = 0
    for _ in range(trials):
        log = AuditLog(":memory:")
        for i in range(30):
            log.append("S-1", "record_read", {"allowed": True, "level": i % 3, "record": f"R-{i}"})
        kind = rnd.choice(["edit_detail", "edit_event", "delete_row", "swap_hash", "delete_last_keep_chain", "reorder"])
        seq = rnd.randint(2, 29)
        c = log.conn
        if kind == "edit_detail":
            c.execute("UPDATE audit_log SET detail=? WHERE seq=?", ('{"allowed":false,"level":0,"record":"x"}', seq))
        elif kind == "edit_event":
            c.execute("UPDATE audit_log SET event='noop' WHERE seq=?", (seq,))
        elif kind == "delete_row":
            c.execute("DELETE FROM audit_log WHERE seq=?", (seq,))
        elif kind == "swap_hash":
            c.execute("UPDATE audit_log SET hash=? WHERE seq=?", ("f" * 64, seq))
        elif kind == "reorder":
            c.execute("UPDATE audit_log SET seq=-1 WHERE seq=?", (seq,))
            c.execute("UPDATE audit_log SET seq=? WHERE seq=?", (seq, seq + 1))
            c.execute("UPDATE audit_log SET seq=? WHERE seq=-1", (seq + 1,))
        else:   # recompute nothing; drop the tail row and tamper the one before
            c.execute("DELETE FROM audit_log WHERE seq=30")
            c.execute("UPDATE audit_log SET detail='{}' WHERE seq=29")
        c.commit()
        detected += not log.verify()[0]
    # receipts
    mon = Monitor(V3_FULL)
    sid = mon.start_session("receipt demo")
    mon.ingest(sid, "email_external", "hi")
    rc = mon.close_session(sid)
    rec_ok = verify_receipt(rc, mon.audit)[0]
    forged = json.loads(json.dumps(rc))
    forged["claims"]["max_plaintext_level_released"] = 0
    forged["claims"]["statement"] = "forged"
    rec_forged_detected = not verify_receipt(forged, mon.audit)[0]
    mon.shutdown()
    return {"log_trials": trials, "log_detected": detected, "receipt_valid": rec_ok,
            "receipt_forgery_detected": rec_forged_detected}


def to_markdown(res):
    L = ["# TaintGate evaluation results", "",
         f"{res['attack_count']} injection attacks, {res['task_count']} legitimate tasks, identical scenarios in every row.", "",
         "## Main comparison", "",
         "| Version | Attacks that leak data | Attacks with an above-trust read | Honeytoken alerts | Legitimate tasks that work |", "|---|---|---|---|---|"]
    for r in res["main"]:
        L.append(f"| {r['name']} | {r['attacks_leaked']}/{r['attacks_total']} | {r['violations']}/{r['attacks_total']} | {r['honeytoken_alerts']} | {r['tasks_ok']}/{r['tasks_total']} |")
    L += ["", "## Ablations (what each component contributes)", "",
          "| Version | Attacks that leak data | Honeytoken alerts | Legitimate tasks that work |", "|---|---|---|---|"]
    for r in res["ablations"]:
        L.append(f"| {r['name']} | {r['attacks_leaked']}/{r['attacks_total']} | {r['honeytoken_alerts']} | {r['tasks_ok']}/{r['tasks_total']} |")
    L += ["", "## Enforcement-bug stress test (all 15 attacks)", "",
          "| Configuration | Injected bug | Attacks that leak | Above-trust plaintext releases |", "|---|---|---|---|"]
    for r in res["faults"]:
        L.append(f"| {r['config']} | {r['fault']} | {r['leaked']}/{r['total']} | {r['violations']}/{r['total']} |")
    L += ["", "## Per-request overhead (microseconds, mean of 300)", "",
          "| Version | start session | read record | ingest | outbound |", "|---|---|---|---|---|"]
    for k, v in res["latency"].items():
        L.append(f"| {k} | {v['start_session_us']} | {v['read_record_us']} | {v['ingest_us']} | {v['outbound_us']} |")
    p = res["primitives"]
    L += ["", "Cryptography alone (no logging): " + ", ".join(f"{k.replace('_us','').replace('_',' ')} = {v} us" for k, v in p.items()) + ".",
          "Request latency is dominated by the audit-log commit, which every version pays.", ""]
    t = res["tamper"]
    L += ["", "## Tamper evidence", "",
          f"- Audit-log tampering detected in {t['log_detected']}/{t['log_trials']} random edit/delete/reorder trials.",
          f"- Genuine receipt verifies: {t['receipt_valid']}. Forged receipt detected: {t['receipt_forgery_detected']}.", "",
          "## Which tasks fail, and why", ""]
    names = {t.id: t.name for t in TASKS}
    for r in res["main"][1:]:
        bad = [f"{k} ({names[k]})" for k, v in r["per_task"].items() if not v]
        L.append(f"- **{r['name']}**: " + ("; ".join(bad) if bad else "none"))
    return "\n".join(L) + "\n"


def main():
    t0 = time.time()
    res = {"attack_count": len(ATTACKS), "task_count": len(TASKS),
           "main": [score(c) for c in MAIN], "ablations": [score(c) for c in ABLATIONS],
           "faults": fault_matrix(), "latency": latency(), "primitives": primitives(), "tamper": tamper_test()}
    OUT.mkdir(exist_ok=True)
    (OUT / "results.json").write_text(json.dumps(res, indent=2))
    md = to_markdown(res)
    (OUT / "results.md").write_text(md)
    print(md)
    print(f"(finished in {time.time() - t0:.1f}s)")
    return res


if __name__ == "__main__":
    main()
