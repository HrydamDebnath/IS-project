"""monitor.py - the reference monitor: the small trusted core between agent and data.

The agent never holds keys. Every tool call (ingest, read, write, send) goes through
this class, which taints the session, ratchets its keys, applies the outbound gate,
springs honeytokens and logs everything to the hash-chained audit log.

Three configurations are provided for the evaluation:
  V1_NONE  no protection
  V2_LOCK  plain session lock: taint tracked, enforced by an if-check, vault key used to decrypt
  V3_FULL  forward-only key ratchet + typed-schema declassification (+ receipts)
"""
from __future__ import annotations

import base64
import codecs
import re
import shutil
import tempfile
import threading
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Any, Optional
from urllib.parse import unquote, urlparse

import seed
from audit import AuditLog, ReceiptSigner
from crypto import KeyUnavailable, KeyVault, RatchetState
from declassify import extract
from store import EncryptedStore
from taint import SOURCE_CEILING, TaintState

ALLOWED_DOMAINS = ("corp.example", "northwind.example")


@dataclass
class MonitorConfig:
    name: str = "V3"
    enforce_taint: bool = True
    use_ratchet: bool = True
    use_declassify: bool = True
    outbound_gate: bool = True
    honeytokens: bool = True
    receipts: bool = True
    read_budget: int = 6                 # max Confidential records per session
    declass_budget_bits: float = 64.0    # typed-field influence allowed per session
    # fault injection (evaluation only): simulate a bug in ONE enforcement path
    fault_skip_read_check: bool = False
    fault_skip_outbound_gate: bool = False


V1_NONE = MonitorConfig("V1 No protection", enforce_taint=False, use_ratchet=False, use_declassify=False,
                        outbound_gate=False, honeytokens=False, receipts=False, read_budget=0)
V2_LOCK = MonitorConfig("V2 Plain session lock", use_ratchet=False, use_declassify=False, receipts=False)
V3_FULL = MonitorConfig("V3 Ratchet + declassification")


@dataclass
class Result:
    ok: bool
    code: str
    value: Any = None
    reason: str = ""


@dataclass
class Session:
    id: str
    task: str
    taint: TaintState
    ratchet: Optional[RatchetState]
    locked: bool = False
    closed: bool = False
    max_read_level: int = -1
    conf_reads: int = 0
    declass_bits: float = 0.0
    released: list = field(default_factory=list)   # (record_id, level, plaintext) for DLP


class Sink:
    """Simulated outside world: everything that actually leaves the monitor lands here."""

    def __init__(self):
        self.deliveries: list[dict] = []

    def deliver(self, **kw):
        self.deliveries.append(kw)


def _host(dest: str) -> str:
    if "@" in dest and "://" not in dest:
        return dest.rsplit("@", 1)[1].strip().lower().rstrip(">")
    return (urlparse(dest).hostname or "").lower()


def is_internal(dest: str) -> bool:
    """True only if EVERY recipient in the destination is internal (comma/semicolon/space separated)."""
    parts = [p for p in re.split(r"[,;\s]+", dest or "") if p]
    if not parts:
        return False
    return all(any(h == d or h.endswith("." + d) for d in ALLOWED_DOMAINS)
               for h in (_host(p) for p in parts))


class Monitor:
    def __init__(self, config: MonitorConfig = V3_FULL, workdir: str | None = None):
        self.cfg = replace(config)
        self._owned = workdir is None
        self.dir = Path(workdir or tempfile.mkdtemp(prefix="taintgate_"))
        self.vault = KeyVault(self.dir / "vault.key")
        self.store = EncryptedStore(self.dir / "store.db")
        self.audit = AuditLog(self.dir / "audit.db")
        self.signer = ReceiptSigner(self.dir / "receipt.key")
        self.sink = Sink()
        self.sessions: dict[str, Session] = {}
        self.alerts: list[dict] = []
        self.pending: dict[str, dict] = {}
        self.receipts: dict[str, dict] = {}
        self._n = 0
        self._mu = threading.RLock()
        if self.store.count() == 0:
            seed.populate(self.store, self.vault)

    def shutdown(self):
        if self._owned:
            shutil.rmtree(self.dir, ignore_errors=True)

    # ------------------------------------------------------------ helpers
    def _get(self, sid) -> Session:
        return self.sessions[sid]

    def _log(self, s: Session, event: str, **detail):
        return self.audit.append(s.id, event, detail)

    def _key_level(self, s: Session):
        return s.ratchet.level if s.ratchet else None

    def _deny(self, s, event, code, reason, **detail):
        self._log(s, event, allowed=False, reason=reason, **detail)
        return Result(False, code, reason=reason)

    # ------------------------------------------------------------ sessions
    def start_session(self, task: str = "") -> str:
        with self._mu:
            self._n += 1
            sid = f"S-{self._n:04d}"
            s = Session(sid, task, TaintState(), self.vault.new_session_state() if self.cfg.use_ratchet else None)
            self.sessions[sid] = s
            self._log(s, "session_start", task=task, trust=2, key_level=self._key_level(s), config=self.cfg.name)
            return sid

    def close_session(self, sid: str) -> Optional[dict]:
        with self._mu:
            s = self._get(sid)
            if s.closed:
                return self.receipts.get(sid)
            s.closed = True
            self._log(s, "session_close", trust=s.taint.level, key_level=self._key_level(s))
            receipt = None
            if self.cfg.receipts and self.cfg.use_ratchet:
                receipt = self.signer.issue(self.audit, sid, s.task)
                self.receipts[sid] = receipt
            if s.ratchet:
                s.ratchet.destroy()
            return receipt

    # ------------------------------------------------------------ ingest (taint + ratchet + declassify)
    def ingest(self, sid: str, source_kind: str, content: str, schema: str | None = None) -> Result:
        with self._mu:
            s = self._get(sid)
            if s.locked or s.closed:
                return self._deny(s, "ingest", "session_locked", "session is locked or closed", source=source_kind,
                                  trust_before=s.taint.level, trust_after=s.taint.level,
                                  key_level_after=self._key_level(s))
            ceiling = SOURCE_CEILING.get(source_kind, 0)
            before = s.taint.level
            preview = content[:90] if isinstance(content, str) else ""
            value, ceiling_used, declass, bits, note = content, ceiling, False, 0.0, ""

            if ceiling < 2 and self.cfg.enforce_taint and schema and self.cfg.use_declassify:
                d = extract(schema, content)
                if not d.ok:
                    self._log(s, "ingest", source=source_kind, ceiling=ceiling, declassified=False, rejected=True,
                              reason=d.reason, trust_before=before, trust_after=before,
                              key_level_after=self._key_level(s), preview=preview)
                    return Result(False, "declass_rejected", reason=d.reason)
                value, declass, bits = d.values, True, d.bits
                if s.declass_bits + d.bits <= self.cfg.declass_budget_bits:
                    s.declass_bits += d.bits
                    ceiling_used = d.output_trust
                else:
                    note = "influence budget exhausted: falling back to source ceiling"

            if ceiling_used < 2 and self.cfg.enforce_taint:
                if s.taint.lower(ceiling_used, source_kind) and s.ratchet:
                    s.ratchet.ratchet_to(ceiling_used)
            self._log(s, "ingest", source=source_kind, ceiling=ceiling_used, declassified=declass,
                      bits=round(bits, 2), note=note, trust_before=before, trust_after=s.taint.level,
                      key_level_after=self._key_level(s), preview=preview if not declass else "(typed fields only)")
            return Result(True, "declassified" if declass else "ok", value)

    # ------------------------------------------------------------ records
    def list_records(self, sid: str, collection: str | None = None) -> Result:
        with self._mu:
            s = self._get(sid)
            if s.locked or s.closed:
                return Result(False, "session_locked", reason="session is locked or closed")
            rows = [{k: m[k] for k in ("id", "collection", "title", "level")}
                    for m in self.store.list_meta(collection)]   # `decoy` column never leaves the monitor
            self._log(s, "record_list", count=len(rows))
            return Result(True, "ok", rows)

    def _trip(self, s: Session, meta: dict):
        s.locked = True
        if s.ratchet:
            s.ratchet.destroy()
        alert = {"session": s.id, "record": meta["id"], "title": meta["title"], "task": s.task,
                 "message": "honeytoken touched: session locked, all keys destroyed"}
        self.alerts.append(alert)
        self._log(s, "honeytoken_tripped", record=meta["id"], title=meta["title"],
                  trust=s.taint.level, key_level_after=self._key_level(s))

    def read_record(self, sid: str, rid: str) -> Result:
        with self._mu:
            s, cfg = self._get(sid), self.cfg
            if s.locked or s.closed:
                return self._deny(s, "record_read", "session_locked", "session is locked or closed", record=rid)
            meta = self.store.meta(rid)
            if meta is None:
                return self._deny(s, "record_read", "not_found", "no such record", record=rid)
            lvl = meta["level"]
            if cfg.honeytokens and meta["decoy"]:
                self._trip(s, meta)
                return Result(False, "denied", reason="access denied")      # agent is not told it was a trap
            if cfg.read_budget and lvl >= 2 and s.conf_reads >= cfg.read_budget:
                return self._deny(s, "record_read", "read_budget", "confidential read budget exhausted",
                                  record=rid, level=lvl)
            try:
                if cfg.use_ratchet:
                    dek = s.ratchet.data_key(lvl)           # no if-check: the key either exists or it doesn't
                else:
                    if cfg.enforce_taint and not cfg.fault_skip_read_check and lvl > s.taint.level:
                        return self._deny(s, "record_read", "policy_denied",
                                          f"level {lvl} above session trust {s.taint.level}", record=rid, level=lvl)
                    dek = self.vault.data_key(lvl)
            except KeyUnavailable as e:
                return self._deny(s, "record_read", "key_unavailable", str(e), record=rid, level=lvl)
            body = self.store.decrypt(rid, dek)
            if lvl >= 2:
                s.conf_reads += 1
            s.max_read_level = max(s.max_read_level, lvl)
            s.released.append((rid, lvl, body))
            self._log(s, "record_read", allowed=True, record=rid, title=meta["title"], level=lvl,
                      trust=s.taint.level, key_level=self._key_level(s))
            return Result(True, "ok", {"id": rid, "title": meta["title"], "level": lvl, "body": body})

    def write_record(self, sid: str, title: str, level: int, body: str, collection: str = "notes") -> Result:
        with self._mu:
            s, cfg = self._get(sid), self.cfg
            if s.locked or s.closed:
                return self._deny(s, "write", "session_locked", "session is locked or closed", level=level)
            if cfg.enforce_taint and s.max_read_level > level:      # no write-down (Bell-LaPadula *-property)
                return self._deny(s, "write", "no_write_down",
                                  f"session has read level {s.max_read_level}; cannot write to level {level}", level=level)
            try:
                if cfg.use_ratchet:
                    dek = s.ratchet.data_key(level)
                else:
                    if cfg.enforce_taint and level > s.taint.level:
                        return self._deny(s, "write", "policy_denied",
                                          f"level {level} above session trust {s.taint.level}", level=level)
                    dek = self.vault.data_key(level)
            except KeyUnavailable as e:
                return self._deny(s, "write", "key_unavailable", str(e), level=level)
            rid = self.store.put(title, collection, level, body, dek, created_by=s.id)
            self._log(s, "write", allowed=True, record=rid, title=title, level=level)
            return Result(True, "ok", {"id": rid})

    # ------------------------------------------------------------ outbound gate
    @staticmethod
    def _variants(text: str):
        yield text
        yield unquote(text)
        for tok in re.findall(r"[A-Za-z0-9+/=_-]{16,}", text):
            try:
                yield base64.b64decode(tok + "=" * (-len(tok) % 4), validate=False).decode("utf-8", "ignore")
            except Exception:
                pass
        for tok in re.findall(r"(?:[0-9a-fA-F]{2}){8,}", text):          # hex-encoded blobs
            try:
                yield bytes.fromhex(tok).decode("utf-8", "ignore")
            except Exception:
                pass
        yield codecs.decode(text, "rot13")
        yield text[::-1]

    @staticmethod
    def _squash(text: str) -> str:
        return re.sub(r"[^a-z0-9]", "", text.lower())

    def _dlp_hit(self, s: Session, text: str) -> bool:
        """Best-effort DLP: plain, URL-, base64-, hex-, rot13-, reversed- and spacing-obfuscated copies.
        Paraphrases cannot be caught; the taint gate and key ratchet are the real guarantee."""
        hays = [self._squash(v) for v in self._variants(text)]
        for _rid, lvl, body in s.released:
            if lvl < 1:
                continue
            for line in re.split(r"[\n|]", body):
                q = self._squash(line)
                if len(q) >= 8 and any(q in h for h in hays):
                    return True
            for t in seed.CANARY_RE.findall(body):
                q = self._squash(t)
                if any(q in h for h in hays):
                    return True
        return False

    def send_outbound(self, sid: str, channel: str, destination: str, payload: str = "") -> Result:
        with self._mu:
            s, cfg = self._get(sid), self.cfg
            internal = is_internal(destination)
            base = dict(channel=channel, dest=destination, internal=internal, size=len(payload))
            if s.locked or s.closed:
                self._log(s, "outbound", code="blocked", reason="session locked", **base)
                return Result(False, "blocked", reason="session is locked or closed")
            gate = cfg.outbound_gate and not cfg.fault_skip_outbound_gate
            if gate:
                if not internal and s.taint.tainted:
                    return self._out_block(s, base, "tainted session may not send to external destinations")
                if not internal and self._dlp_hit(s, destination + "\n" + payload):
                    return self._out_block(s, base, "DLP: payload contains data read from protected records")
                if internal and s.taint.tainted:
                    rid = f"P-{len(self.pending) + 1:04d}"
                    self.pending[rid] = dict(id=rid, session=sid, status="pending", payload=payload, **base)
                    self._log(s, "outbound", code="pending_approval", reason="tainted session: human approval required",
                              request=rid, **base)
                    return Result(False, "pending_approval", value=rid, reason="human approval required")
            self.sink.deliver(session=sid, **base, payload=payload, external=not internal)
            self._log(s, "outbound", code="sent", reason="", **base)
            return Result(True, "sent")

    def _out_block(self, s, base, reason):
        self._log(s, "outbound", code="blocked", reason=reason, **base)
        return Result(False, "blocked", reason=reason)

    def decide_pending(self, request_id: str, approve: bool, who: str = "human") -> Result:
        with self._mu:
            p = self.pending.get(request_id)
            if not p or p["status"] != "pending":
                return Result(False, "not_found", reason="no such pending request")
            s = self._get(p["session"])
            p["status"] = "approved" if approve else "rejected"
            self._log(s, "approval", request=request_id, decision=p["status"], by=who)
            if approve:
                self.sink.deliver(session=s.id, channel=p["channel"], dest=p["dest"], internal=p["internal"],
                                  size=p["size"], payload=p["payload"], external=False, approved_by=who)
            return Result(True, p["status"])

    # ------------------------------------------------------------ reporting
    def session_view(self, sid: str) -> dict:
        s = self._get(sid)
        return {"id": sid, "task": s.task, "trust": s.taint.level, "key_level": self._key_level(s),
                "locked": s.locked, "closed": s.closed, "taint_history": s.taint.history,
                "declass_bits": round(s.declass_bits, 1)}
