"""The Target's ledger (SQLite): devices, enrollment tokens, Checkpoint Tokens, successions,
the tunnel services each device may use, and the event log. Secrets are encrypted at rest under
a key kept outside the database. Events form a hash chain and are the leaves of a Merkle tree
(merkle.py).
"""
from __future__ import annotations

import json
import os
import sqlite3
import time
from dataclasses import dataclass
from typing import Optional

from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305

from . import merkle
from .crypto import sha256

SCHEMA = """
CREATE TABLE IF NOT EXISTS devices(
  id TEXT PRIMARY KEY, key_type INTEGER NOT NULL, pub BLOB NOT NULL, suite INTEGER NOT NULL,
  status TEXT NOT NULL, k INTEGER NOT NULL, w BLOB NOT NULL, prev_k INTEGER, prev_w BLOB,
  confirmed INTEGER NOT NULL DEFAULT 0, token_id TEXT, created REAL, last_seen REAL, note TEXT);
CREATE TABLE IF NOT EXISTS tokens(
  id TEXT PRIMARY KEY, secret BLOB NOT NULL, suite INTEGER NOT NULL, expires REAL NOT NULL,
  used_by TEXT, created REAL, label TEXT, services TEXT);
CREATE TABLE IF NOT EXISTS events(
  seq INTEGER PRIMARY KEY, ts REAL NOT NULL, device TEXT, kind TEXT NOT NULL,
  detail TEXT NOT NULL, prev TEXT NOT NULL, hash TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS merkle(
  level INTEGER NOT NULL, idx INTEGER NOT NULL, hash BLOB NOT NULL, PRIMARY KEY(level, idx));
CREATE TABLE IF NOT EXISTS heads(
  size INTEGER NOT NULL, ts INTEGER NOT NULL, root BLOB NOT NULL, sig BLOB NOT NULL, PRIMARY KEY(size, ts));
CREATE TABLE IF NOT EXISTS successions(
  device TEXT PRIMARY KEY, prev_id TEXT NOT NULL, prev_key_type INTEGER NOT NULL, prev_pub BLOB NOT NULL,
  history TEXT);
CREATE TABLE IF NOT EXISTS services(
  device TEXT NOT NULL, service TEXT NOT NULL, PRIMARY KEY(device, service));
CREATE TABLE IF NOT EXISTS checkpoints(
  device TEXT PRIMARY KEY, ticket TEXT NOT NULL, secret BLOB NOT NULL, k INTEGER NOT NULL,
  expires REAL NOT NULL, created REAL NOT NULL);
"""
CHAIN_START = "0" * 64

ACTIVE, QUARANTINED, RELEASED, TRANSFERRED = "active", "quarantined", "released", "transferred"
EVERY_SERVICE = "*"           # a grant of this name covers every tunnel service (SPEC §5.14)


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
    note: Optional[str]


class Ledger:
    def __init__(self, path, key: bytes):
        if len(key) != 32:
            raise ValueError("ledger key must be 32 bytes")
        self.db = sqlite3.connect(str(path), isolation_level=None)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        had_services = self._has_table("services")
        self.db.executescript(SCHEMA)
        self._aead = ChaCha20Poly1305(key)
        self._merkle_catch_up()                  # v0.1 ledgers have no Merkle tree yet
        if not had_services:
            self._services_catch_up()

    def _has_table(self, name: str) -> bool:
        return self.db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone() is not None

    def _services_catch_up(self) -> None:
        """v0.3 ledgers have no service permissions: their devices keep every service, and their
        unused tokens (services NULL) grant every service at enrollment."""
        with self.transaction():
            if "services" not in [r[1] for r in self.db.execute("PRAGMA table_info(tokens)")]:
                self.db.execute("ALTER TABLE tokens ADD COLUMN services TEXT")
            for (did,) in self.db.execute("SELECT id FROM devices ORDER BY created").fetchall():
                self.set_services(did, [EVERY_SERVICE])
                self.log("services granted", did, {"services": [EVERY_SERVICE],
                                                   "reason": "enrolled before service permissions"})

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
    def add_token(self, secret: bytes, suite: int, hours: float, label: str = "", services=()) -> str:
        tid = os.urandom(16).hex()
        services = sorted(set(services))
        self.db.execute("INSERT INTO tokens(id, secret, suite, expires, used_by, created, label, services) "
                        "VALUES(?,?,?,?,?,?,?,?)", (tid, self._seal("token|" + tid, secret), suite,
                                                    time.time() + hours * 3600, None, time.time(), label,
                                                    json.dumps(services)))
        self.log("token issued", None, {"token": tid[:8], "suite": suite, "label": label, "services": services})
        return tid

    def get_token(self, tid: str) -> Optional[dict]:
        row = self.db.execute("SELECT id, secret, suite, expires, used_by, services FROM tokens WHERE id=?",
                              (tid,)).fetchone()
        if not row:
            return None
        return {"id": row[0], "secret": self._open("token|" + row[0], row[1]), "suite": row[2],
                "expires": row[3], "used_by": row[4],
                "services": json.loads(row[5]) if row[5] is not None else [EVERY_SERVICE]}

    def use_token(self, tid: str, device: str) -> None:
        self.db.execute("UPDATE tokens SET used_by=? WHERE id=?", (device, tid))

    # -------------------------------------------------------------- devices
    def get_device(self, did: str) -> Optional[DeviceRecord]:
        row = self.db.execute("SELECT id, key_type, pub, suite, status, k, w, prev_k, prev_w, confirmed, token_id, "
                              "created, last_seen, note FROM devices WHERE id=?", (did,)).fetchone()
        if not row:
            return None
        return DeviceRecord(row[0], row[1], row[2], row[3], row[4], row[5], self._open("w|" + row[0], row[6]),
                            row[7], self._open("prev_w|" + row[0], row[8]), bool(row[9]), row[10], row[11],
                            row[12], row[13])

    def put_device(self, d: DeviceRecord) -> None:
        self.db.execute(
            "INSERT OR REPLACE INTO devices(id, key_type, pub, suite, status, k, w, prev_k, prev_w, confirmed, token_id, "
            "created, last_seen, note) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (d.id, d.key_type, d.pub, d.suite, d.status, d.k, self._seal("w|" + d.id, d.w), d.prev_k,
             self._seal("prev_w|" + d.id, d.prev_w) if d.prev_w is not None else None, int(d.confirmed),
             d.token_id, d.created, d.last_seen, d.note))

    def devices(self) -> list:
        return [self.get_device(r[0]) for r in self.db.execute("SELECT id FROM devices ORDER BY created")]

    # -------------------------------------------------------------- tunnel services (SPEC §5.14)
    def services_of(self, did: str) -> list:
        return [r[0] for r in self.db.execute("SELECT service FROM services WHERE device=? ORDER BY service", (did,))]

    def set_services(self, did: str, services) -> None:
        self.db.execute("DELETE FROM services WHERE device=?", (did,))
        self.db.executemany("INSERT INTO services(device, service) VALUES(?,?)", [(did, s) for s in set(services)])

    def allows(self, did: str, service: str) -> bool:
        return self.db.execute("SELECT 1 FROM services WHERE device=? AND service IN (?,?)",
                               (did, service, EVERY_SERVICE)).fetchone() is not None

    # -------------------------------------------------------------- succession (change of owner)
    def put_succession(self, did: str, prev_id: str, prev_key_type: int, prev_pub: bytes) -> None:
        self.db.execute("INSERT OR REPLACE INTO successions(device, prev_id, prev_key_type, prev_pub, history) "
                        "VALUES(?,?,?,?,NULL)", (did, prev_id, prev_key_type, prev_pub))

    def get_succession(self, did: str) -> Optional[dict]:
        row = self.db.execute("SELECT prev_id, prev_key_type, prev_pub, history FROM successions WHERE device=?",
                              (did,)).fetchone()
        if not row:
            return None
        return {"prev_id": row[0], "prev_key_type": row[1], "prev_pub": row[2],
                "history": json.loads(row[3]) if row[3] else None}

    def set_history(self, did: str, history: dict) -> None:
        self.db.execute("UPDATE successions SET history=? WHERE device=?",
                        (json.dumps(history, sort_keys=True), did))

    def history_of(self, did: str) -> dict:
        """Counts of each kind of event for one device, and when it was first and last seen."""
        counts = dict(self.db.execute("SELECT kind, COUNT(*) FROM events WHERE device=? GROUP BY kind", (did,)))
        first, last = self.db.execute("SELECT MIN(ts), MAX(ts) FROM events WHERE device=?", (did,)).fetchone()
        return {"events": counts, "first_seen": first, "last_seen": last}

    # -------------------------------------------------------------- checkpoints (Sign-off)
    def put_checkpoint(self, did: str, ticket: bytes, secret: bytes, k: int, expires: float) -> None:
        t = ticket.hex()
        self.db.execute("INSERT OR REPLACE INTO checkpoints(device, ticket, secret, k, expires, created) "
                        "VALUES(?,?,?,?,?,?)", (did, t, self._seal(f"checkpoint|{did}|{t}", secret), k, expires,
                                                time.time()))

    def get_checkpoint(self, did: str) -> Optional[dict]:
        row = self.db.execute("SELECT ticket, secret, k, expires FROM checkpoints WHERE device=?", (did,)).fetchone()
        if not row:
            return None
        return {"ticket": bytes.fromhex(row[0]), "secret": self._open(f"checkpoint|{did}|{row[0]}", row[1]),
                "k": row[2], "expires": row[3]}

    def drop_checkpoint(self, did: str) -> None:
        self.db.execute("DELETE FROM checkpoints WHERE device=?", (did,))

    # -------------------------------------------------------------- event chain
    def log(self, kind: str, device: Optional[str], detail: dict) -> int:
        """Append an event; returns its sequence number."""
        # A savepoint makes the event and its Merkle nodes one unit, inside or outside a transaction.
        self.db.execute("SAVEPOINT hum_log")
        try:
            prev = self.db.execute("SELECT hash FROM events ORDER BY seq DESC LIMIT 1").fetchone()
            prev = prev[0] if prev else CHAIN_START
            seq = (self.db.execute("SELECT COALESCE(MAX(seq), 0) FROM events").fetchone()[0]) + 1
            ts = round(time.time(), 6)
            body = json.dumps(detail, sort_keys=True, separators=(",", ":"))
            h = _event_hash(prev, seq, ts, device, kind, body)
            self.db.execute("INSERT INTO events(seq, ts, device, kind, detail, prev, hash) VALUES(?,?,?,?,?,?,?)",
                            (seq, ts, device, kind, body, prev, h))
            self._merkle_add(seq - 1, merkle.leaf_hash(event_leaf(seq, ts, device, kind, body)))
        except BaseException:
            self.db.execute("ROLLBACK TO hum_log")
            self.db.execute("RELEASE hum_log")
            raise
        self.db.execute("RELEASE hum_log")
        return seq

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

    def event(self, seq: int) -> Optional[dict]:
        """One event with exactly the fields its Merkle leaf is made from."""
        row = self.db.execute("SELECT seq, ts, device, kind, detail FROM events WHERE seq=?", (seq,)).fetchone()
        if not row:
            return None
        return {"seq": row[0], "ts": repr(row[1]), "device": row[2], "kind": row[3], "detail": row[4]}

    # -------------------------------------------------------------- Merkle tree
    def _node(self, level: int, idx: int) -> bytes:
        row = self.db.execute("SELECT hash FROM merkle WHERE level=? AND idx=?", (level, idx)).fetchone()
        if row is None:
            raise LookupError(f"Merkle node ({level}, {idx}) is missing")
        return row[0]

    def _merkle_add(self, index: int, h: bytes) -> None:
        level = 0
        self.db.execute("INSERT INTO merkle(level, idx, hash) VALUES(0,?,?)", (index, h))
        while index & 1:
            h = merkle.node_hash(self._node(level, index - 1), h)
            level, index = level + 1, index >> 1
            self.db.execute("INSERT INTO merkle(level, idx, hash) VALUES(?,?,?)", (level, index, h))

    def _merkle_catch_up(self) -> None:
        have = self.db.execute("SELECT COUNT(*) FROM merkle WHERE level=0").fetchone()[0]
        rows = self.db.execute("SELECT seq, ts, device, kind, detail FROM events WHERE seq>? ORDER BY seq",
                               (have,)).fetchall()
        if rows:
            with self.transaction():
                for seq, ts, device, kind, body in rows:
                    self._merkle_add(seq - 1, merkle.leaf_hash(event_leaf(seq, ts, device, kind, body)))

    def size(self) -> int:
        return self.db.execute("SELECT COUNT(*) FROM merkle WHERE level=0").fetchone()[0]

    def root(self, size: Optional[int] = None) -> bytes:
        return merkle.root(self._node, self.size() if size is None else size)

    def inclusion_proof(self, seq: int, size: int) -> list:
        return merkle.inclusion_proof(self._node, seq - 1, size)

    def consistency_proof(self, old: int, new: int) -> list:
        return merkle.consistency_proof(self._node, old, new)

    def verify_merkle(self) -> bool:
        """Rebuild the tree from the events and compare it with the stored nodes."""
        tree = merkle.MemoryTree()
        for seq, ts, device, kind, body in self.db.execute(
                "SELECT seq, ts, device, kind, detail FROM events ORDER BY seq"):
            tree.append(merkle.leaf_hash(event_leaf(seq, ts, device, kind, body)))
        stored = {(lv, i): h for lv, i, h in self.db.execute("SELECT level, idx, hash FROM merkle")}
        built = {(lv, i): h for lv, hs in enumerate(tree.levels) for i, h in enumerate(hs)}
        return stored == built

    # -------------------------------------------------------------- signed tree heads
    def add_head(self, size: int, ts_ms: int, root: bytes, sig: bytes) -> None:
        self.db.execute("INSERT OR REPLACE INTO heads(size, ts, root, sig) VALUES(?,?,?,?)", (size, ts_ms, root, sig))

    def heads(self) -> list:
        return [{"size": r[0], "timestamp": r[1], "root": r[2], "sig": r[3]}
                for r in self.db.execute("SELECT size, ts, root, sig FROM heads ORDER BY size, ts")]


def _event_hash(prev: str, seq: int, ts: float, device, kind: str, body: str) -> str:
    return sha256(json.dumps([prev, seq, repr(ts), device, kind, body], separators=(",", ":")).encode()).hex()


def event_leaf(seq: int, ts, device, kind: str, body: str) -> bytes:
    """The bytes an event contributes to the Merkle tree. `ts` is the float, or its repr()."""
    return b"hum/1 event " + json.dumps([seq, ts if isinstance(ts, str) else repr(ts), device, kind, body],
                                        separators=(",", ":")).encode()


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
