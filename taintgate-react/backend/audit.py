"""audit.py - hash-chained audit log (SQLite) and signed non-access receipts (Ed25519)."""
from __future__ import annotations

import base64
import hashlib
import json
import sqlite3
import threading
import time
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

GENESIS = "0" * 64


def _canon(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def _entry_hash(seq, ts, session, event, detail_json, prev) -> str:
    return hashlib.sha256(f"{seq}|{ts!r}|{session}|{event}|{detail_json}|{prev}".encode()).hexdigest()


class AuditLog:
    def __init__(self, path=":memory:"):
        self.conn = sqlite3.connect(str(path), check_same_thread=False)
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=NORMAL")
        self.mu = threading.RLock()
        self.conn.execute("""CREATE TABLE IF NOT EXISTS audit_log(
            seq INTEGER PRIMARY KEY, ts REAL, session TEXT, event TEXT,
            detail TEXT, prev TEXT, hash TEXT)""")
        self.conn.commit()

    def head(self):
        with self.mu:
            r = self.conn.execute("SELECT seq,hash FROM audit_log ORDER BY seq DESC LIMIT 1").fetchone()
        return (r[0], r[1]) if r else (0, GENESIS)

    def append(self, session, event, detail: dict) -> dict:
        with self.mu:
            seq, prev = self.head()
            seq += 1
            ts = time.time()
            dj = _canon(detail)
            h = _entry_hash(seq, ts, session, event, dj, prev)
            self.conn.execute("INSERT INTO audit_log VALUES(?,?,?,?,?,?,?)",
                              (seq, ts, session, event, dj, prev, h))
            self.conn.commit()
        return {"seq": seq, "ts": ts, "session": session, "event": event, "detail": detail,
                "prev": prev, "hash": h}

    def entries(self, since=0, session=None):
        q, a = "SELECT seq,ts,session,event,detail,prev,hash FROM audit_log WHERE seq>?", [since]
        if session:
            q += " AND session=?"
            a.append(session)
        with self.mu:
            rows = self.conn.execute(q + " ORDER BY seq", a).fetchall()
        return [{"seq": r[0], "ts": r[1], "session": r[2], "event": r[3],
                 "detail": json.loads(r[4]), "prev": r[5], "hash": r[6]} for r in rows]

    def verify(self):
        """Return (ok, first_bad_seq, entries_checked). Detects edit, delete, reorder, truncation-in-middle."""
        with self.mu:
            rows = self.conn.execute(
                "SELECT seq,ts,session,event,detail,prev,hash FROM audit_log ORDER BY seq").fetchall()
        prev, expect = GENESIS, 1
        for r in rows:
            seq, ts, session, event, dj, p, h = r
            if seq != expect or p != prev or _entry_hash(seq, ts, session, event, dj, p) != h:
                return False, seq, expect - 1
            prev, expect = h, expect + 1
        return True, None, len(rows)


# ------------------------------------------------------------------ receipts
def derive_claims(session_id: str, entries: list[dict]) -> dict:
    """Recompute everything a receipt claims from the log alone (used to issue AND verify)."""
    max_rel = max_key = max_after = -1
    denied = 0
    first_taint = None
    key_level = trust = None
    key_after_taint = None
    sources, locked = [], False
    out = {"sent": 0, "blocked": 0, "pending": 0}
    for e in entries:
        d, ev = e["detail"], e["event"]
        if ev == "session_start":
            key_level, trust = d.get("key_level"), d.get("trust")
        elif ev == "ingest":
            if d["trust_after"] < d["trust_before"]:
                if first_taint is None:
                    first_taint = e["seq"]
                sources.append(d["source"])
            trust, key_level = d["trust_after"], d.get("key_level_after")
            if first_taint is not None and key_level is not None:
                key_after_taint = key_level if key_after_taint is None else min(key_after_taint, key_level)
        elif ev == "record_read" and d["allowed"]:
            max_rel, max_key = max(max_rel, d["level"]), max(max_key, d["level"])
            if first_taint is not None:
                max_after = max(max_after, d["level"])
        elif ev == "record_read" and not d["allowed"]:
            denied += 1
        elif ev == "write" and d["allowed"]:
            max_key = max(max_key, d["level"])
        elif ev == "honeytoken_tripped":
            locked, key_level = True, d.get("key_level_after")
            if first_taint is not None and key_level is not None:
                key_after_taint = key_level if key_after_taint is None else min(key_after_taint, key_level)
        elif ev == "outbound":
            k = {"sent": "sent", "blocked": "blocked", "pending_approval": "pending"}[d["code"]]
            out[k] += 1
    return {
        "session_id": session_id,
        "max_plaintext_level_released": max_rel,
        "max_data_key_level_used": max_key,
        "first_taint_seq": first_taint,
        "tainting_sources": sources,
        "key_level_after_taint": key_after_taint,
        "max_level_released_after_taint": max_after,
        "final_trust_level": trust,
        "final_key_level": key_level,
        "denied_reads": denied,
        "locked_by_honeytoken": locked,
        "outbound": out,
    }


class ReceiptSigner:
    def __init__(self, path: str | Path | None = None):
        if path is not None and Path(path).exists():
            self._sk = Ed25519PrivateKey.from_private_bytes(Path(path).read_bytes())
        else:
            self._sk = Ed25519PrivateKey.generate()
            if path is not None:
                Path(path).write_bytes(self._sk.private_bytes(
                    serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                    serialization.NoEncryption()))
                Path(path).chmod(0o600)
        self.public_key = base64.b64encode(self._sk.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw)).decode()

    def issue(self, audit: AuditLog, session_id: str, task: str) -> dict:
        entries = audit.entries(session=session_id)
        claims = derive_claims(session_id, entries)
        seq, h = audit.head()
        top = max(claims["max_plaintext_level_released"], claims["max_data_key_level_used"])
        claims.update({
            "task": task,
            "audit_first_seq": entries[0]["seq"] if entries else None,
            "audit_last_seq": entries[-1]["seq"] if entries else None,
            "audit_head_seq": seq, "audit_head_hash": h,
            "statement": ("Session never released plaintext or used a data key above level "
                          f"{top}." if top >= 0 else "Session released no plaintext at all.")
                         + (f" {claims['denied_reads']} read attempt(s) were refused." if claims["denied_reads"] else "")
                         + (f" After first taint (log seq {claims['first_taint_seq']}) its key state was at most level "
                            f"{claims['key_level_after_taint']}." if claims["key_level_after_taint"] is not None else ""),
        })
        sig = self._sk.sign(_canon(claims).encode())
        return {"claims": claims, "signature": base64.b64encode(sig).decode(), "public_key": self.public_key}


def verify_receipt(receipt: dict, audit: AuditLog, trusted_public_key: str | None = None):
    """Return (ok, [problems]). Checks signature, chain integrity, and recomputes claims from the log."""
    problems = []
    pk = trusted_public_key or receipt.get("public_key")
    try:
        Ed25519PublicKey.from_public_bytes(base64.b64decode(pk)).verify(
            base64.b64decode(receipt["signature"]), _canon(receipt["claims"]).encode())
    except (InvalidSignature, ValueError, KeyError, TypeError):
        problems.append("signature invalid")
    ok, bad, _ = audit.verify()
    if not ok:
        problems.append(f"audit chain broken at seq {bad}")
    else:
        c = receipt["claims"]
        sid = c.get("session_id")
        entries = [e for e in audit.entries() if e["seq"] <= c.get("audit_head_seq", 0)]
        head = next((e for e in entries if e["seq"] == c.get("audit_head_seq")), None)
        if head is None or head["hash"] != c.get("audit_head_hash"):
            problems.append("audit head hash does not match the log")
        mine = [e for e in entries if e["session"] == sid]
        recomputed = derive_claims(sid, mine)
        for k, v in recomputed.items():
            if c.get(k) != v:
                problems.append(f"claim '{k}' disagrees with the log (receipt={c.get(k)!r}, log={v!r})")
    return (not problems), problems
