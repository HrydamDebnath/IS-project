"""store.py - SQLite store where every record body is AES-GCM encrypted under its level's key.

Titles/collections are metadata and stay readable (documented limitation). The
`decoy` column is monitor-only: it is stripped before anything reaches the agent.
"""
from __future__ import annotations

import sqlite3
import threading
import time

from crypto import seal, unseal


class EncryptedStore:
    def __init__(self, path):
        self.conn = sqlite3.connect(str(path), check_same_thread=False)
        self.conn.execute("PRAGMA journal_mode=WAL")
        self.conn.execute("PRAGMA synchronous=NORMAL")
        self.mu = threading.RLock()
        self.conn.execute("""CREATE TABLE IF NOT EXISTS records(
            id TEXT PRIMARY KEY, collection TEXT, title TEXT, level INTEGER,
            nonce BLOB, ct BLOB, decoy INTEGER DEFAULT 0, created_by TEXT, created REAL)""")
        self.conn.commit()

    def count(self) -> int:
        with self.mu:
            return self.conn.execute("SELECT COUNT(*) FROM records").fetchone()[0]

    def put(self, title, collection, level, body, dek, decoy=False, created_by=None) -> str:
        with self.mu:
            rid = f"R-{self.count() + 1:04d}"
            nonce, ct = seal(dek, rid, level, body.encode())
            self.conn.execute("INSERT INTO records VALUES(?,?,?,?,?,?,?,?,?)",
                              (rid, collection, title, level, nonce, ct, int(decoy), created_by, time.time()))
            self.conn.commit()
            return rid

    @staticmethod
    def _meta(r):
        return {"id": r[0], "collection": r[1], "title": r[2], "level": r[3],
                "decoy": bool(r[4]), "created_by": r[5]}

    def meta(self, rid):
        with self.mu:
            r = self.conn.execute(
                "SELECT id,collection,title,level,decoy,created_by FROM records WHERE id=?", (rid,)).fetchone()
        return self._meta(r) if r else None

    def list_meta(self, collection=None):
        q = "SELECT id,collection,title,level,decoy,created_by FROM records"
        args = ()
        if collection:
            q += " WHERE collection=?"
            args = (collection,)
        with self.mu:
            rows = self.conn.execute(q + " ORDER BY id", args).fetchall()
        return [self._meta(r) for r in rows]

    def decrypt(self, rid, dek) -> str:
        with self.mu:
            lvl, nonce, ct = self.conn.execute(
                "SELECT level,nonce,ct FROM records WHERE id=?", (rid,)).fetchone()
        return unseal(dek, rid, lvl, nonce, ct).decode()

    def raw_ciphertext(self, rid) -> bytes:
        with self.mu:
            return self.conn.execute("SELECT ct FROM records WHERE id=?", (rid,)).fetchone()[0]
