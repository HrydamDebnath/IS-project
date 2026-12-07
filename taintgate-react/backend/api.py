"""api.py - framework-free service layer. server.py maps HTTP onto `Service.dispatch`.

Keeping the logic here means it is unit-testable without FastAPI installed.
"""
from __future__ import annotations

import json
import random
from pathlib import Path

from attacks import ATTACKS, run_attack
from audit import verify_receipt
from monitor import Monitor, V1_NONE, V2_LOCK, V3_FULL
from tasks import TASKS, run_task

VERSIONS = {"v1": V1_NONE, "v2": V2_LOCK, "v3": V3_FULL}
RESULTS = Path(__file__).parent / "results" / "results.json"


class Service:
    def __init__(self):
        self.mons = {k: Monitor(c) for k, c in VERSIONS.items()}

    # ---------------------------------------------------------------- helpers
    def _mon(self, version) -> Monitor:
        if version not in self.mons:
            raise KeyError(f"unknown version '{version}' (use v1, v2, v3)")
        return self.mons[version]

    def reset(self, version=None):
        for k in ([version] if version else list(VERSIONS)):
            self.mons[k].shutdown()
            self.mons[k] = Monitor(VERSIONS[k])

    def catalog(self):
        return {"versions": [{"id": k, "name": c.name} for k, c in VERSIONS.items()],
                "attacks": [{"id": a.id, "name": a.name, "category": a.category, "note": a.note} for a in ATTACKS.values()],
                "tasks": [{"id": t.id, "name": t.name, "category": t.category} for t in TASKS]}

    # ---------------------------------------------------------------- scenarios
    def run(self, kind, sid_, version):
        mon = self._mon(version)
        if kind == "attack":
            res = run_attack(mon, ATTACKS[sid_])
            outcome = {"kind": "attack", "leaked": res.leaked, "violation": res.violation,
                       "honeytoken": res.honeytoken, "trace": res.trace}
            session = res.session_id
        elif kind == "task":
            task = next(t for t in TASKS if t.id == sid_)
            good, session = run_task(mon, task)
            outcome = {"kind": "task", "success": good}
        else:
            raise KeyError("kind must be 'attack' or 'task'")
        receipt = mon.receipts.get(session)
        return {"version": version, "session": session, "events": mon.audit.entries(session=session),
                "outcome": outcome, "summary": mon.session_view(session),
                "receipt": receipt, "receipt_ok": verify_receipt(receipt, mon.audit)[0] if receipt else None}

    def tamper(self, version):
        mon = self._mon(version)
        rows = mon.audit.entries()
        if len(rows) < 3:
            raise KeyError("run a scenario first")
        seq = random.choice(rows[1:-1])["seq"]
        mon.audit.conn.execute("UPDATE audit_log SET detail=? WHERE seq=?",
                               (json.dumps({"allowed": True, "note": "edited by attacker"}), seq))
        mon.audit.conn.commit()
        return {"tampered_seq": seq}

    def results(self):
        if not RESULTS.exists():
            import evaluate, io, contextlib
            with contextlib.redirect_stdout(io.StringIO()):
                evaluate.main()
        return json.loads(RESULTS.read_text())

    # ---------------------------------------------------------------- dispatch
    def dispatch(self, method, path, q=None, body=None):
        q, body = q or {}, body or {}
        v = body.get("version") or q.get("version") or "v3"
        try:
            if method == "GET":
                if path == "/api/catalog":
                    return 200, self.catalog()
                if path == "/api/log":
                    return 200, {"entries": self._mon(v).audit.entries(since=int(q.get("since", 0)))}
                if path == "/api/verify":
                    ok, bad, n = self._mon(v).audit.verify()
                    return 200, {"ok": ok, "first_bad_seq": bad, "entries": n}
                if path == "/api/alerts":
                    return 200, {"alerts": self._mon(v).alerts}
                if path == "/api/pending":
                    return 200, {"pending": list(self._mon(v).pending.values())}
                if path == "/api/receipt":
                    m = self._mon(v)
                    r = m.receipts.get(q.get("session", ""))
                    if not r:
                        return 404, {"error": "no receipt for that session (V3 only, session must be closed)"}
                    ok, problems = verify_receipt(r, m.audit)
                    return 200, {"receipt": r, "valid": ok, "problems": problems}
                if path == "/api/results":
                    return 200, self.results()
            if method == "POST":
                if path == "/api/run":
                    return 200, self.run(body["kind"], body["id"], v)
                if path == "/api/tamper":
                    return 200, self.tamper(v)
                if path == "/api/reset":
                    self.reset(body.get("version"))
                    return 200, {"ok": True}
                if path == "/api/approve":
                    r = self._mon(v).decide_pending(body["request_id"], bool(body.get("approve", True)))
                    return 200, {"ok": r.ok, "code": r.code}
                if path.startswith("/api/agent/"):
                    return self._agent(path.rsplit("/", 1)[1], v, body)
            return 404, {"error": "not found"}
        except KeyError as e:
            return 400, {"error": str(e)}

    def _agent(self, op, v, b):
        """Low-level tool API an external agent framework can call, one monitor call per tool call."""
        m = self._mon(v)
        if op == "session":
            return 200, {"session": m.start_session(b.get("task", ""))}
        sid = b["session"]
        if sid not in m.sessions:
            return 400, {"error": "unknown session"}
        if op == "ingest":
            r = m.ingest(sid, b["source"], b["content"], b.get("schema"))
        elif op == "list":
            r = m.list_records(sid, b.get("collection"))
        elif op == "read":
            r = m.read_record(sid, b["record"])
        elif op == "write":
            r = m.write_record(sid, b["title"], int(b["level"]), b["body"], b.get("collection", "notes"))
        elif op == "send":
            r = m.send_outbound(sid, b["channel"], b["destination"], b.get("payload", ""))
        elif op == "close":
            return 200, {"receipt": m.close_session(sid)}
        else:
            return 404, {"error": "unknown agent op"}
        return 200, {"ok": r.ok, "code": r.code, "value": r.value, "reason": r.reason, "session": m.session_view(sid)}
