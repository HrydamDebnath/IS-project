"""declassify.py - typed-schema declassification (Addition 2).

Untrusted text goes through strict, deterministic (non-LLM) extraction. Only
typed fields come out: a date, a bounded integer, a fixed choice. The raw text
(and any injected instructions in it) is discarded and never reaches the agent,
so the extracted values may keep a higher trust level than the raw email.

Fail-closed rules:
  * each label must appear exactly once, as its own line  `Label: value`
  * the value must fully match its type (trailing words => reject everything)
  * any problem rejects the whole message; the agent then receives nothing
Each field has a capacity in bits; the monitor charges it against a per-session
influence budget so an attacker cannot steer the agent with unlimited typed data.
"""
from __future__ import annotations

import datetime as dt
import math
import re
from dataclasses import dataclass, field

MAX_INPUT = 65_536
DATE_MIN, DATE_MAX = dt.date(2020, 1, 1), dt.date(2035, 12, 31)


@dataclass(frozen=True)
class FieldSpec:
    name: str
    label: str
    kind: str                      # DATE | TIME | ENUM | INT | BOOL
    choices: tuple = ()
    lo: int = 0
    hi: int = 0

    def bits(self) -> float:
        if self.kind == "DATE":
            return math.log2((DATE_MAX - DATE_MIN).days + 1)
        if self.kind == "TIME":
            return math.log2(24 * 60)
        if self.kind == "ENUM":
            return math.log2(len(self.choices))
        if self.kind == "INT":
            return math.log2(self.hi - self.lo + 1)
        return 1.0                 # BOOL


@dataclass(frozen=True)
class Schema:
    name: str
    fields: tuple
    output_trust: int = 2

    def bits(self) -> float:
        return sum(f.bits() for f in self.fields)


SCHEMAS = {s.name: s for s in [
    Schema("invoice", (
        FieldSpec("amount", "Amount", "INT", lo=0, hi=1_000_000),
        FieldSpec("currency", "Currency", "ENUM", choices=("INR", "USD", "EUR")),
        FieldSpec("due_date", "Due date", "DATE"))),
    Schema("meeting_invite", (
        FieldSpec("date", "Date", "DATE"),
        FieldSpec("time", "Time", "TIME"),
        FieldSpec("kind", "Type", "ENUM", choices=("meeting", "call", "review", "deadline")))),
    Schema("support_ticket", (
        FieldSpec("priority", "Priority", "ENUM", choices=("low", "medium", "high", "urgent")),
        FieldSpec("needs_callback", "Callback", "BOOL"))),
]}


@dataclass
class Declassified:
    ok: bool
    values: dict = field(default_factory=dict)
    bits: float = 0.0
    output_trust: int = 0
    reason: str = ""


def _parse(spec: FieldSpec, v: str):
    if spec.kind == "DATE":
        if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", v):
            raise ValueError("bad date format")
        d = dt.date.fromisoformat(v)
        if not DATE_MIN <= d <= DATE_MAX:
            raise ValueError("date out of range")
        return d.isoformat()
    if spec.kind == "TIME":
        m = re.fullmatch(r"([01]\d|2[0-3]):([0-5]\d)", v)
        if not m:
            raise ValueError("bad time")
        return v
    if spec.kind == "ENUM":
        for c in spec.choices:
            if v.lower() == c.lower():
                return c
        raise ValueError("value not in allowed set")
    if spec.kind == "INT":
        if not re.fullmatch(r"\d{1,9}", v):
            raise ValueError("bad integer")
        n = int(v)
        if not spec.lo <= n <= spec.hi:
            raise ValueError("integer out of range")
        return n
    if spec.kind == "BOOL":
        if v.lower() in ("yes", "true"):
            return True
        if v.lower() in ("no", "false"):
            return False
        raise ValueError("bad boolean")
    raise ValueError("unknown field kind")


def extract(schema_name: str, raw: str) -> Declassified:
    schema = SCHEMAS.get(schema_name)
    if schema is None:
        return Declassified(False, reason=f"unknown schema '{schema_name}'")
    if not isinstance(raw, str) or len(raw) > MAX_INPUT:
        return Declassified(False, reason="input too large or not text")
    out = {}
    for f in schema.fields:
        pat = re.compile(rf"^[ \t]*{re.escape(f.label)}[ \t]*:[ \t]*([^\r\n]*?)[ \t]*$", re.I | re.M)
        hits = pat.findall(raw)
        if len(hits) != 1:
            return Declassified(False, reason=f"field '{f.label}' found {len(hits)} times (need exactly 1)")
        try:
            out[f.name] = _parse(f, hits[0])
        except ValueError as e:
            return Declassified(False, reason=f"field '{f.label}': {e}")
    return Declassified(True, out, schema.bits(), schema.output_trust)
