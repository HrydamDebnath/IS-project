"""crypto.py - one key per level, linked by a forward-only (one-way) ratchet.

    K2 (Confidential) --H--> K1 (Internal) --H--> K0 (Public)

Whoever holds K2 can compute K1 and K0 by hashing. Whoever holds only K1 can
compute K0 but can NOT go back to K2 (that would mean inverting SHA-256).
A tainted session is therefore handed down the ladder and the higher key is
overwritten: from then on it is mathematically unable to decrypt level-2 data.

Data-encryption keys (DEKs) are derived from the level key with HKDF, so a DEK
never reveals the level key it came from either.
"""
from __future__ import annotations

import hashlib
import os
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

TOP_LEVEL = 2
LEVEL_NAMES = {0: "Public", 1: "Internal", 2: "Confidential"}


class KeyUnavailable(Exception):
    """The session's ratchet state cannot derive the requested level's key."""


def ratchet_step(key: bytes) -> bytes:
    """One-way step K_{l} -> K_{l-1}."""
    return hashlib.sha256(b"taintgate/ratchet/v1" + key).digest()


def derive_data_key(level_key: bytes, level: int) -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                info=f"taintgate/data/v1/L{level}".encode()).derive(level_key)


def seal(dek: bytes, record_id: str, level: int, plaintext: bytes) -> tuple[bytes, bytes]:
    """AES-256-GCM; record id and level are bound as associated data."""
    nonce = os.urandom(12)
    return nonce, AESGCM(dek).encrypt(nonce, plaintext, f"{record_id}|{level}".encode())


def unseal(dek: bytes, record_id: str, level: int, nonce: bytes, ct: bytes) -> bytes:
    return AESGCM(dek).decrypt(nonce, ct, f"{record_id}|{level}".encode())


class RatchetState:
    """The only key material a session ever holds (monitor-side, never the agent).

    `level` is the highest level whose key this state can still derive;
    -1 means every key has been destroyed (session locked or closed).
    """

    def __init__(self, level: int, key: bytes):
        self._level = level
        self._key = bytearray(key)
        self.max_level_used = -1
        self.history = [level]

    @property
    def level(self) -> int:
        return self._level

    def ratchet_to(self, new_level: int) -> bool:
        """Move DOWN to new_level, overwriting the higher keys. Never moves up."""
        if new_level >= self._level:
            return False
        while self._level > max(new_level, 0):
            self._key[:] = ratchet_step(bytes(self._key))   # in-place overwrite
            self._level -= 1
        if new_level < 0:
            self.destroy()
        else:
            self.history.append(self._level)
        return True

    def destroy(self) -> None:
        for i in range(len(self._key)):
            self._key[i] = 0
        self._level = -1
        if self.history[-1] != -1:
            self.history.append(-1)

    def data_key(self, level: int) -> bytes:
        if level > self._level or self._level < 0:
            raise KeyUnavailable(
                f"key for level {level} cannot be derived from ratchet state at level {self._level}")
        k = bytes(self._key)
        for _ in range(self._level - level):
            k = ratchet_step(k)
        self.max_level_used = max(self.max_level_used, level)
        return derive_data_key(k, level)


class KeyVault:
    """Holds the master key K2. Only the monitor process may touch it."""

    def __init__(self, path: str | Path | None = None, master: bytes | None = None):
        if master is None and path is not None and Path(path).exists():
            master = Path(path).read_bytes()
        if master is None:
            master = os.urandom(32)
            if path is not None:
                p = Path(path)
                p.write_bytes(master)
                os.chmod(p, 0o600)
        self._k2 = master

    def level_key(self, level: int) -> bytes:
        k = self._k2
        for _ in range(TOP_LEVEL - level):
            k = ratchet_step(k)
        return k

    def data_key(self, level: int) -> bytes:           # admin/seeding + baseline modes
        return derive_data_key(self.level_key(level), level)

    def new_session_state(self) -> RatchetState:
        return RatchetState(TOP_LEVEL, self._k2)
