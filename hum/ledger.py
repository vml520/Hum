"""The Target's ledger (SQLite).

Holds every enrolled device (public key, cipher suite, status, current and previous winding),
the one-time enrollment tokens, and an append-only event log. Secrets (winding states and
token secrets) are encrypted at rest with a ledger key kept outside the database, so a
copied database file alone gives nothing away.

Each event's hash covers the previous event's hash, forming a chain: editing or deleting a
past event breaks every hash after it, which `verify_chain()` reports.
"""
from __future__ import annotations

import json
import os
import sqlite3
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from .crypto import sha256

SCHEMA = """
CREATE TABLE IF NOT EXISTS devices(
  id TEXT PRIMARY KEY, key_type INTEGER NOT NULL, pub BLOB NOT NULL, suite INTEGER NOT NULL,
  status TEXT NOT NULL, k INTEGER NOT NULL, w BLOB NOT NULL, prev_k INTEGER, prev_w BLOB,
  confirmed INTEGER NOT NULL DEFAULT 0, token_id TEXT, created REAL, last_seen REAL,
  sessions INTEGER NOT NULL DEFAULT 0, note TEXT);
CREATE TABLE IF NOT EXISTS tokens(
  id TEXT PRIMARY KEY, secret BLOB NOT NULL, suite INTEGER NOT NULL, expires REAL NOT NULL,
  used_by TEXT, created REAL, label TEXT);
CREATE TABLE IF NOT EXISTS events(
  seq INTEGER PRIMARY KEY, ts REAL NOT NULL, device TEXT, kind TEXT NOT NULL,
  detail TEXT NOT NULL, prev TEXT NOT NULL, hash TEXT NOT NULL);
"""
CHAIN_START = "0" * 64

ACTIVE, QUARANTINED, RELEASED = "active", "quarantined", "released"


@dataclass
class DeviceRecord:
    id: str
    key_type: int
    pub: bytes
    suite: int
    status: str
    k: int
    w: bytes
    prev_k: Optional[int]
    prev_w: Optional[bytes]
    confirmed: bool
    token_id: Optional[str]
    created: float
    last_seen: Optional[float]
    sessions: int
    note: Optional[str]


class Ledger:
    def __init__(self, path, key: bytes):
        if len(key) != 32:
            raise ValueError("ledger key must be 32 bytes")
        self.db = sqlite3.connect(str(path), isolation_level=None)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.executescript(SCHEMA)
        self._aead = ChaCha20Poly1305(key)

    # -------------------------------------------------------------- secrets at rest
    def _seal(self, where: str, value: bytes) -> bytes:
        nonce = os.urandom(12)
        return nonce + self._aead.encrypt(nonce, value, b"hum/1 ledger " + where.encode())

    def _open(self, where: str, blob: Optional[bytes]) -> Optional[bytes]:
        if blob is None:
            return None
        return self._aead.decrypt(blob[:12], blob[12:], b"hum/1 ledger " + where.encode())

    def transaction(self):
        return _Tx(self.db)

    # -------------------------------------------------------------- tokens
    def add_token(self, secret: bytes, suite: int, hours: float, label: str = "") -> str:
        tid = os.urandom(16).hex()
        self.db.execute("INSERT INTO tokens(id, secret, suite, expires, used_by, created, label) VALUES(?,?,?,?,?,?,?)",
                        (tid, self._seal("token|" + tid, secret), suite, time.time() + hours * 3600, None, time.time(), label))
        self.log("token issued", None, {"token": tid[:8], "suite": suite, "label": label})
        return tid

    def get_token(self, tid: str) -> Optional[dict]:
        row = self.db.execute("SELECT id, secret, suite, expires, used_by FROM tokens WHERE id=?", (tid,)).fetchone()
        if not row:
            return None
        return {"id": row[0], "secret": self._open("token|" + row[0], row[1]), "suite": row[2],
                "expires": row[3], "used_by": row[4]}

    def use_token(self, tid: str, device: str) -> None:
        self.db.execute("UPDATE tokens SET used_by=? WHERE id=?", (device, tid))

    # -------------------------------------------------------------- devices
    def get_device(self, did: str) -> Optional[DeviceRecord]:
        row = self.db.execute("SELECT id, key_type, pub, suite, status, k, w, prev_k, prev_w, confirmed, token_id, "
                              "created, last_seen, sessions, note FROM devices WHERE id=?", (did,)).fetchone()
        if not row:
            return None
        return DeviceRecord(row[0], row[1], row[2], row[3], row[4], row[5], self._open("w|" + row[0], row[6]),
                            row[7], self._open("prev_w|" + row[0], row[8]), bool(row[9]), row[10], row[11],
                            row[12], row[13], row[14])

    def put_device(self, d: DeviceRecord) -> None:
        self.db.execute(
            "INSERT OR REPLACE INTO devices(id, key_type, pub, suite, status, k, w, prev_k, prev_w, confirmed, token_id, "
            "created, last_seen, sessions, note) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (d.id, d.key_type, d.pub, d.suite, d.status, d.k, self._seal("w|" + d.id, d.w), d.prev_k,
             self._seal("prev_w|" + d.id, d.prev_w) if d.prev_w is not None else None, int(d.confirmed),
             d.token_id, d.created, d.last_seen, d.sessions, d.note))

    def devices(self) -> list:
        return [self.get_device(r[0]) for r in self.db.execute("SELECT id FROM devices ORDER BY created")]

    # -------------------------------------------------------------- event chain
    def log(self, kind: str, device: Optional[str], detail: dict) -> None:
        prev = self.db.execute("SELECT hash FROM events ORDER BY seq DESC LIMIT 1").fetchone()
        prev = prev[0] if prev else CHAIN_START
        seq = (self.db.execute("SELECT COALESCE(MAX(seq), 0) FROM events").fetchone()[0]) + 1
        ts = round(time.time(), 6)
        body = json.dumps(detail, sort_keys=True, separators=(",", ":"))
        h = _event_hash(prev, seq, ts, device, kind, body)
        self.db.execute("INSERT INTO events(seq, ts, device, kind, detail, prev, hash) VALUES(?,?,?,?,?,?,?)",
                        (seq, ts, device, kind, body, prev, h))

    def events(self, device: Optional[str] = None, limit: int = 100) -> list:
        q = "SELECT seq, ts, device, kind, detail FROM events"
        args: tuple = ()
        if device:
            q += " WHERE device=?"
            args = (device,)
        q += " ORDER BY seq DESC LIMIT ?"
        rows = self.db.execute(q, args + (limit,)).fetchall()
        return [{"seq": r[0], "ts": r[1], "device": r[2], "kind": r[3], "detail": json.loads(r[4])} for r in reversed(rows)]

    def verify_chain(self) -> tuple:
        """Returns (ok, number of events, seq of the first bad event or None)."""
        prev, n = CHAIN_START, 0
        for seq, ts, device, kind, body, p, h in self.db.execute(
                "SELECT seq, ts, device, kind, detail, prev, hash FROM events ORDER BY seq"):
            n += 1
            if p != prev or h != _event_hash(prev, seq, ts, device, kind, body):
                return False, n, seq
            prev = h
        return True, n, None

    def head(self) -> str:
        row = self.db.execute("SELECT hash FROM events ORDER BY seq DESC LIMIT 1").fetchone()
        return row[0] if row else CHAIN_START


def _event_hash(prev: str, seq: int, ts: float, device, kind: str, body: str) -> str:
    return sha256(json.dumps([prev, seq, repr(ts), device, kind, body], separators=(",", ":")).encode()).hex()


class _Tx:
    """`with ledger.transaction():` — everything inside commits together or not at all."""
    def __init__(self, db):
        self.db = db

    def __enter__(self):
        self.db.execute("BEGIN IMMEDIATE")
        return self

    def __exit__(self, exc_type, exc, tb):
        self.db.execute("ROLLBACK" if exc_type else "COMMIT")
        return False
