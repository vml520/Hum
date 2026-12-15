"""The Target: issues enrollment bundles, verifies devices, keeps the ledger, opens sessions,
and decides which tunnel services each device may use (SPEC §5.14).

TargetHandshake is sans-IO (bytes in, bytes out), so any transport can carry it. The rules it
applies are in SPEC: winding checks, forks and resumption in §5.9, change of owner in §5.12.
"""
from __future__ import annotations

import base64
import json
import os
import time
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

from . import merkle, winding
from .anchors import anchor_exists, anchor_path, load_anchor, new_anchor, write_private
from .crypto import (KEY_TYPE_NAMES, KEY_TYPES, Transcript, device_id, get_suite, kx_respond, sha256,
                     load_public_key, mac_equal, sig_input, verify)
from .ledger import ACTIVE, QUARANTINED, RELEASED, TRANSFERRED, DeviceRecord, Ledger, event_leaf
from .session import Session, checkpoint_secret, derive_keys, resumption_binder
from .wire import FLAG_RETRY, REJECT_DENIED, REJECT_RETRY_LATER, Msg, ProtocolError, decode, encode

BUNDLE_PREFIX = "hum1-"


@dataclass
class Policy:
    max_failures: int = 10        # failed attempts allowed per window, per network peer
    failure_window: float = 60.0  # seconds
    cooldown: float = 300.0       # seconds blocked after too many failures
    handshake_timeout: float = 30.0
    checkpoint_lifetime: float = 86400.0   # how long a Checkpoint Token from Sign-off can be resumed


class RateLimiter:
    def __init__(self, policy: Policy, clock=time.monotonic):
        self.p, self.clock = policy, clock
        self.fails: dict = {}
        self.until: dict = {}

    def blocked(self, key) -> bool:
        return key is not None and self.until.get(key, 0) > self.clock()

    def fail(self, key) -> None:
        if key is None:
            return
        now = self.clock()
        q = self.fails.setdefault(key, deque())
        q.append(now)
        while q and q[0] < now - self.p.failure_window:
            q.popleft()
        if len(q) >= self.p.max_failures:
            self.until[key] = now + self.p.cooldown
            q.clear()


class Target:
    def __init__(self, anchor, ledger: Ledger, policy: Optional[Policy] = None, clock=time.monotonic):
        self.anchor = anchor
        self.ledger = ledger
        self.policy = policy or Policy()
        self.clock = clock
        self.now = time.time          # wall clock for checkpoint expiry and signed heads
        self.limiter = RateLimiter(self.policy, clock)

    # -------------------------------------------------------------- setup
    @classmethod
    def init(cls, directory, key_type=None, anchor: str = "software", tpm=None) -> "Target":
        """Create a Target. anchor: "software" (target.key; Ed25519 unless key_type is P-256)
        or "tpm" (a P-256 key inside the TPM 2.0 at `tpm`, see tpm.py)."""
        d = Path(directory)
        d.mkdir(parents=True, exist_ok=True)
        if anchor_exists(d, "target"):
            raise FileExistsError(f"{d} already holds a Target")
        a = new_anchor(anchor, key_type, tpm)
        a.save(anchor_path(d, "target", a))
        write_private(d / "ledger.key", os.urandom(32))
        (d / "target.json").write_text(json.dumps({"hum": 1, "key_type": KEY_TYPE_NAMES[a.key_type],
                                                   "anchor": a.kind, "created": time.time()}, indent=2))
        t = cls.open(d, tpm=tpm)
        t.ledger.log("target created", None, {"key_type": KEY_TYPE_NAMES[a.key_type], "anchor": a.kind,
                                               "public_key": a.public_bytes().hex()})
        return t

    @classmethod
    def open(cls, directory, policy: Optional[Policy] = None, tpm=None) -> "Target":
        d = Path(directory)
        anchor = load_anchor(d, "target", tpm)
        ledger = Ledger(d / "ledger.sqlite", (d / "ledger.key").read_bytes())
        return cls(anchor, ledger, policy)

    def issue_token(self, suite: int = 1, hours: float = 24, label: str = "", address: str = "",
                    services=()) -> str:
        """A one-time enrollment bundle for one device, which may then use these tunnel services.
        It holds a secret: deliver it privately."""
        get_suite(suite)
        secret = os.urandom(32)
        tid = self.ledger.add_token(secret, suite, hours, label, _service_names(services))
        bundle = {"v": 1, "address": address, "suite": suite, "target_key_type": self.anchor.key_type,
                  "target_pub": base64.b64encode(self.anchor.public_bytes()).decode(),
                  "token_id": tid, "token": base64.b64encode(secret).decode(), "expires": time.time() + hours * 3600}
        return BUNDLE_PREFIX + base64.urlsafe_b64encode(json.dumps(bundle).encode()).decode().rstrip("=")

    def release(self, did: str, reason: str = "") -> None:
        """Retire a device's identity, e.g. after a fork; it can enroll again with a new bundle."""
        d = self.ledger.get_device(did)
        if not d:
            raise KeyError(did)
        with self.ledger.transaction():
            d.status, d.note = RELEASED, reason or "released by operator"
            self.ledger.put_device(d)
            self.ledger.drop_checkpoint(did)
            self.ledger.log("released", did, {"reason": d.note})

    # -------------------------------------------------------------- tunnel services
    def grant(self, did: str, services) -> list:
        """Let a device use these tunnel services from its next connection; returns all it may use."""
        return self._change_services(did, services, grant=True)

    def revoke(self, did: str, services) -> list:
        """Stop a device using these services from its next connection; returns what it may still use."""
        return self._change_services(did, services, grant=False)

    def _change_services(self, did: str, services, grant: bool) -> list:
        names = set(_service_names(services))
        with self.ledger.transaction():
            if not self.ledger.get_device(did):
                raise KeyError(did)
            have = set(self.ledger.services_of(did))
            new = have | names if grant else have - names
            if new != have:
                self.ledger.set_services(did, new)
                self.ledger.log("services granted" if grant else "services revoked", did,
                                {"services": sorted(new ^ have)})
        return sorted(new)

    def authorize(self, did: str, service: str) -> bool:
        """May this device use this service? A refusal is logged."""
        if self.ledger.allows(did, service):
            return True
        self.ledger.log("service refused", did, {"service": service})
        return False

    def handshake(self, peer: str = "") -> "TargetHandshake":
        return TargetHandshake(self, peer)

    # -------------------------------------------------------------- Sign-off
    def checkpoint(self, session: Session) -> Optional[bytes]:
        """Sign-off: a CHECKPOINT message for this session's device, or None if the device's
        winding has moved on since the session began."""
        did = session.device_id.hex()
        ticket = os.urandom(16)
        expires = int(self.now() + self.policy.checkpoint_lifetime)
        with self.ledger.transaction():
            dev = self.ledger.get_device(did)
            if dev is None or dev.status != ACTIVE or dev.k != session.k or self.policy.checkpoint_lifetime <= 0:
                return None
            self.ledger.put_checkpoint(did, ticket, checkpoint_secret(session.resumption_master, ticket),
                                       dev.k, expires)
            self.ledger.log("signed off", did, {"k": dev.k, "checkpoint": ticket.hex()[:8], "expires": expires})
        body = encode(Msg.CHECKPOINT, ticket=ticket, k=session.k, expires=expires, sig=b"")
        sig = self.anchor.sign(checkpoint_sig_input(session.binding, body))
        return encode(Msg.CHECKPOINT, ticket=ticket, k=session.k, expires=expires, sig=sig)

    # -------------------------------------------------------------- change of owner
    def transfer(self, did: str, note: str = "") -> dict:
        """Close an identity for a change of owner and return its history certificate."""
        with self.ledger.transaction():
            d = self.ledger.get_device(did)
            if not d:
                raise KeyError(did)
            hist = self.ledger.history_of(did)
            detail = {"public_key": d.pub.hex(), "key_type": KEY_TYPE_NAMES[d.key_type], "status_before": d.status,
                      "winding": d.k, "first_seen": hist["first_seen"], "last_seen": hist["last_seen"],
                      "events": hist["events"], "note": note}
            d.status, d.note = TRANSFERRED, note or "transferred to a new owner"
            self.ledger.put_device(d)
            self.ledger.drop_checkpoint(did)
            seq = self.ledger.log("transferred", did, detail)
        head = self.sign_head()
        return {"hum_history": 1, "event": self.ledger.event(seq), "head": head,
                "proof": [h.hex() for h in self.ledger.inclusion_proof(seq, head["size"])]}

    def import_history(self, did: str, certificate: dict, previous_target_key: bytes) -> dict:
        """Attach a previous owner's history certificate to the identity that replaced it here,
        checked with nothing but that owner's Target public key."""
        head, e = certificate["head"], certificate["event"]
        if bytes.fromhex(head["target_key"]) != previous_target_key:
            raise ValueError("the certificate is not from the Target with that key")
        root = bytes.fromhex(head["root"])
        if not merkle.verify_head(int(head["target_key_type"]), previous_target_key, int(head["size"]),
                                  int(head["timestamp"]), root, base64.b64decode(head["signature"])):
            raise ValueError("the certificate's signed head does not verify")
        leaf = merkle.leaf_hash(event_leaf(int(e["seq"]), e["ts"], e["device"], e["kind"], e["detail"]))
        if not merkle.verify_inclusion(leaf, int(e["seq"]) - 1, int(head["size"]),
                                       [bytes.fromhex(x) for x in certificate["proof"]], root):
            raise ValueError("the transfer event is not in the previous owner's signed log")
        if e["kind"] != "transferred":
            raise ValueError("not a transfer certificate")
        detail = json.loads(e["detail"])
        key_type = KEY_TYPES[detail["key_type"]]
        old_pub = bytes.fromhex(detail["public_key"])
        if device_id(key_type, old_pub).hex() != e["device"]:
            raise ValueError("the certificate's key does not match its device ID")
        succ = self.ledger.get_succession(did)
        if succ is None:
            raise ValueError("this device never proved it held a previous key (enroll it with --replaces)")
        if (succ["prev_key_type"], succ["prev_pub"]) != (key_type, old_pub):
            raise ValueError("this device replaced a different identity than the certificate describes")
        history = dict(detail, previous_device=e["device"], transferred=float(e["ts"]),
                       from_target=sha256(previous_target_key).hex()[:16],
                       head={"size": head["size"], "root": head["root"], "timestamp": head["timestamp"]})
        with self.ledger.transaction():
            self.ledger.set_history(did, history)
            self.ledger.log("history imported", did, {
                "previous_device": e["device"], "from_target": history["from_target"],
                "status_before": detail["status_before"], "events": detail["events"]})
        return history

    # -------------------------------------------------------------- signed ledger heads
    def sign_head(self) -> dict:
        """Sign the ledger's current Merkle tree head and keep it."""
        size = self.ledger.size()
        root = self.ledger.root(size)
        ts = int(self.now() * 1000)
        sig = self.anchor.sign(merkle.head_message(size, ts, root))
        self.ledger.add_head(size, ts, root, sig)
        return self.head_json(size, ts, root, sig)

    def head_json(self, size: int, ts: int, root: bytes, sig: bytes) -> dict:
        return {"hum_head": 1, "size": size, "timestamp": ts, "root": root.hex(),
                "signature": base64.b64encode(sig).decode(), "target_key_type": self.anchor.key_type,
                "target_key": self.anchor.public_bytes().hex()}

    def verify_ledger(self) -> dict:
        """Check the event hash chain, the Merkle tree against the events, and every signed head."""
        chain_ok, n, bad = self.ledger.verify_chain()
        tree_ok = self.ledger.verify_merkle()
        heads = self.ledger.heads()
        bad_heads = [h["size"] for h in heads if h["size"] > n or not tree_ok
                     or h["root"] != self.ledger.root(h["size"])
                     or not merkle.verify_head(self.anchor.key_type, self.anchor.public_bytes(), h["size"],
                                               h["timestamp"], h["root"], h["sig"])]
        return {"ok": chain_ok and tree_ok and not bad_heads, "events": n, "chain_ok": chain_ok,
                "first_bad_event": bad, "merkle_ok": tree_ok, "root": self.ledger.root(n).hex() if tree_ok else None,
                "heads": len(heads), "bad_heads": bad_heads}


def _service_names(services) -> list:
    if isinstance(services, str):
        raise TypeError("services is a list of names")
    return sorted(set(services))


def checkpoint_sig_input(session_binding: bytes, checkpoint_body: bytes) -> bytes:
    """What the Target signs for a Checkpoint Token: the token, bound to its session."""
    return sig_input(b"target checkpoint", sha256(session_binding, checkpoint_body))


class TargetHandshake:
    """One connection's handshake. Feed each received message to receive(); it returns
    (reply bytes, Session or None). A Session comes back once the handshake succeeds."""

    def __init__(self, target: Target, peer: str):
        self.t = target
        self.peer = peer or None
        self.state = "start"
        self.mode = None
        self.started = target.clock()

    @property
    def done(self) -> bool:
        return self.state in ("done", "failed")

    def receive(self, data: bytes):
        if self.state == "start":
            mtype, f = decode(data, (Msg.HELLO, Msg.ENROLL_HELLO, Msg.RESUME))
            if mtype == Msg.HELLO:
                return self._session_hello(data, f), None
            if mtype == Msg.RESUME:
                return self._resume_hello(data, f), None
            return self._enroll_hello(data, f), None
        if self.state == "challenged":
            if self.t.clock() - self.started > self.t.policy.handshake_timeout:
                return self._reject("handshake timed out", self.did, count=False), None
            if self.mode == "session":
                return self._session_proof(data)
            if self.mode == "resumption":
                return self._resume_proof(data)
            return self._enroll_proof(data)
        raise ProtocolError("handshake already finished")

    # -------------------------------------------------------------- helpers
    def _reject(self, reason: str, did: Optional[str], code: int = REJECT_DENIED, count: bool = True) -> bytes:
        self.state = "failed"
        # Count failures against the address only: counting them per device ID would let anyone
        # lock a device out by failing in its name.
        if count:
            self.t.limiter.fail(self.peer)
        self.t.ledger.log("refused", did, {"reason": reason, "peer": self.peer})
        return encode(Msg.REJECT, code=code)

    def _challenge(self, label: bytes, hello: bytes, suite: int, share: bytes) -> bytes:
        self.transcript = Transcript(label)
        self.transcript.absorb(hello)
        share_back, self.z = kx_respond(suite, share)
        nonce = os.urandom(32)
        th = self.transcript.peek(encode(Msg.CHALLENGE, eph=share_back, nonce=nonce, sig=b""))
        sig = self.t.anchor.sign(sig_input(b"target challenge", th))
        msg = encode(Msg.CHALLENGE, eph=share_back, nonce=nonce, sig=sig)
        self.transcript.absorb(msg)
        self.state = "challenged"
        return msg

    def _ack(self, k: int, w_new: bytes):
        th = self.transcript.peek(encode(Msg.ACK, k=k, sig=b""))
        msg = encode(Msg.ACK, k=k, sig=self.t.anchor.sign(sig_input(b"target ack", th)))
        th4 = self.transcript.absorb(msg)
        self.state = "done"
        session = Session(self.suite, derive_keys(self.z, w_new, th4), False, bytes.fromhex(self.did), k)
        session.resumed = self.mode == "resumption"
        return msg, session

    def _quarantine_fork(self, dev: DeviceRecord, presented_k: int):
        """The device's key proved a history the ledger doesn't have: quarantine the identity."""
        dev.status = QUARANTINED
        dev.note = f"fork: presented winding {presented_k}, ledger at {dev.k} (previous {dev.prev_k})"
        self.t.ledger.put_device(dev)
        self.t.ledger.drop_checkpoint(self.did)
        self.t.ledger.log("fork detected", self.did, {"presented_k": presented_k, "ledger_k": dev.k,
                                                       "previous_k": dev.prev_k, "peer": self.peer,
                                                       "via": self.mode})
        self.state = "failed"
        return encode(Msg.REJECT, code=REJECT_DENIED), None

    def _advance(self, dev: DeviceRecord, base: tuple, kind: str, th3: bytes):
        """Turn the winding from `base` (inside the caller's transaction) and acknowledge."""
        k_new, w_new = base[0] + 1, winding.advance(base[1], self.z, th3)
        dev.prev_k, dev.prev_w = base
        dev.k, dev.w = k_new, w_new
        dev.confirmed, dev.last_seen = True, time.time()
        self.t.ledger.put_device(dev)
        self.t.ledger.drop_checkpoint(self.did)       # used, or overtaken by this session
        self.t.ledger.log(kind, self.did, {"k": k_new, "peer": self.peer})
        return k_new, w_new

    def _proof_th(self, mtype: Msg, f: dict) -> tuple:
        """Transcript hashes: what the MAC covers, and what the signature or binder covers (the MAC too)."""
        if mtype == Msg.PROOF:
            th_mac = self.transcript.peek(encode(mtype, k=f["k"], flags=f["flags"], sig=b"", mac=bytes(32)))
            th_sig = self.transcript.peek(encode(mtype, k=f["k"], flags=f["flags"], sig=b"", mac=f["mac"]))
        elif mtype == Msg.SUCCESSION_PROOF:
            prev = {"prev_key_type": f["prev_key_type"], "prev_pub": f["prev_pub"]}
            th_mac = self.transcript.peek(encode(mtype, sig=b"", mac=bytes(32), prev_sig=b"", **prev))
            th_sig = self.transcript.peek(encode(mtype, sig=b"", mac=f["mac"], prev_sig=f["prev_sig"], **prev))
        elif mtype == Msg.RESUME_PROOF:
            th_mac = self.transcript.peek(encode(mtype, k=f["k"], flags=f["flags"], binder=bytes(32), mac=bytes(32)))
            th_sig = self.transcript.peek(encode(mtype, k=f["k"], flags=f["flags"], binder=bytes(32), mac=f["mac"]))
        else:
            th_mac = self.transcript.peek(encode(mtype, sig=b"", mac=bytes(32)))
            th_sig = self.transcript.peek(encode(mtype, sig=b"", mac=f["mac"]))
        return th_mac, th_sig

    # -------------------------------------------------------------- Session
    def _session_hello(self, data: bytes, f: dict) -> bytes:
        self.mode, self.did = "session", f["device_id"].hex()
        if self.t.limiter.blocked(self.peer):
            return self._reject("rate limited", self.did, REJECT_RETRY_LATER, count=False)
        dev = self.t.ledger.get_device(self.did)
        if dev is None:
            return self._reject("unknown device", self.did)
        if dev.status != ACTIVE:
            return self._reject(f"device is {dev.status}", self.did)
        if f["suite"] != dev.suite:
            return self._reject("cipher suite does not match enrollment", self.did)
        self.suite = dev.suite
        try:
            return self._challenge(b"session", data, dev.suite, f["eph"])
        except ProtocolError as e:
            return self._reject(str(e), self.did)

    def _session_proof(self, data: bytes):
        mtype, f = decode(data, Msg.PROOF)
        th, th_sig = self._proof_th(mtype, f)
        dev = self.t.ledger.get_device(self.did)
        if dev is None or dev.status != ACTIVE:
            return self._reject("device no longer active", self.did), None
        if not verify(dev.key_type, dev.pub, f["sig"], sig_input(b"device proof", th_sig)):
            return self._reject("bad device signature", self.did), None
        th3 = self.transcript.absorb(data)
        with self.t.ledger.transaction():
            dev = self.t.ledger.get_device(self.did)          # re-read inside the transaction
            if dev.status != ACTIVE:
                return self._reject("device no longer active", self.did), None
            if f["k"] == dev.k and mac_equal(f["mac"], winding.proof(dev.w, th)):
                base, kind = (dev.k, dev.w), "session"
            elif (f["flags"] & FLAG_RETRY and dev.prev_k is not None and f["k"] == dev.prev_k
                  and mac_equal(f["mac"], winding.proof(dev.prev_w, th))):
                base, kind = (dev.prev_k, dev.prev_w), "session (recovered unacknowledged state)"
            else:
                # Signed by the real identity key, but with a history we don't have: a fork.
                return self._quarantine_fork(dev, f["k"])
            k_new, w_new = self._advance(dev, base, kind, th3)
        return self._ack(k_new, w_new)

    # -------------------------------------------------------------- Resumption
    def _resume_hello(self, data: bytes, f: dict) -> bytes:
        self.mode, self.did = "resumption", f["device_id"].hex()
        if self.t.limiter.blocked(self.peer):
            return self._reject("rate limited", self.did, REJECT_RETRY_LATER, count=False)
        dev = self.t.ledger.get_device(self.did)
        cp = self.t.ledger.get_checkpoint(self.did) if dev else None
        if dev is None or dev.status != ACTIVE or cp is None or cp["ticket"] != f["ticket"]:
            return self._reject("checkpoint unknown or already used", self.did)
        if cp["k"] != dev.k or cp["expires"] <= self.t.now():
            # The real ticket, just stale: not an attack, so not counted against the address.
            return self._reject("checkpoint expired or overtaken", self.did, count=False)
        if f["suite"] != dev.suite:
            return self._reject("cipher suite does not match enrollment", self.did)
        self.suite, self.ticket = dev.suite, f["ticket"]
        try:
            return self._challenge(b"resumption", data, dev.suite, f["eph"])
        except ProtocolError as e:
            return self._reject(str(e), self.did)

    def _resume_proof(self, data: bytes):
        mtype, f = decode(data, Msg.RESUME_PROOF)
        th, th_bind = self._proof_th(mtype, f)
        th3 = self.transcript.peek(data)
        with self.t.ledger.transaction():
            dev = self.t.ledger.get_device(self.did)
            cp = self.t.ledger.get_checkpoint(self.did)
            if dev is None or dev.status != ACTIVE or cp is None or cp["ticket"] != self.ticket:
                return self._reject("checkpoint used or revoked during the handshake", self.did), None
            # The binder stands in for the signature: only a holder of the checkpoint can make it.
            if not mac_equal(f["binder"], resumption_binder(cp["secret"], th_bind)):
                return self._reject("bad checkpoint binder", self.did), None
            self.transcript.absorb(data)
            # A checkpoint is valid only at the winding it was issued at: any other history is a fork.
            if not (f["k"] == dev.k == cp["k"] and mac_equal(f["mac"], winding.proof(dev.w, th))):
                return self._quarantine_fork(dev, f["k"])
            k_new, w_new = self._advance(dev, (dev.k, dev.w), "resumed", th3)
        return self._ack(k_new, w_new)

    # -------------------------------------------------------------- Enrollment
    def _enroll_hello(self, data: bytes, f: dict) -> bytes:
        self.mode, self.did = "enrollment", None
        if self.t.limiter.blocked(self.peer):
            return self._reject("rate limited", None, REJECT_RETRY_LATER, count=False)
        tid = f["token_id"].hex()
        tok = self.t.ledger.get_token(tid)
        if tok is None or tok["expires"] < time.time():
            return self._reject("unknown or expired enrollment token", None)
        if f["suite"] != tok["suite"]:
            return self._reject("cipher suite does not match the token", None)
        try:
            load_public_key(f["key_type"], f["device_pub"])
        except ProtocolError:
            return self._reject("invalid device public key", None)
        self.did = device_id(f["key_type"], f["device_pub"]).hex()
        if tok["used_by"] and tok["used_by"] != self.did:
            return self._reject("enrollment token already used", self.did)
        existing = self.t.ledger.get_device(self.did)
        if existing and existing.status == QUARANTINED:
            return self._reject("device is quarantined; release it first", self.did)
        if existing and existing.status == ACTIVE and (existing.confirmed or existing.token_id != tid):
            return self._reject("device already enrolled", self.did)
        self.suite, self.token, self.tid, self.hello_fields = f["suite"], tok["secret"], tid, f
        try:
            return self._challenge(b"enrollment", data, f["suite"], f["eph"])
        except ProtocolError as e:
            return self._reject(str(e), self.did)

    def _enroll_proof(self, data: bytes):
        mtype, f = decode(data, (Msg.ENROLL_PROOF, Msg.SUCCESSION_PROOF))
        th, th_sig = self._proof_th(mtype, f)
        h = self.hello_fields
        if not verify(h["key_type"], h["device_pub"], f["sig"], sig_input(b"device enrollment", th_sig)):
            return self._reject("bad device signature", self.did), None
        if not mac_equal(f["mac"], winding.token_proof(self.token, th)):
            return self._reject("bad enrollment token proof", self.did), None
        prev_id = None
        if mtype == Msg.SUCCESSION_PROOF:
            # The key being replaced signed this enrollment too: one device holds both keys.
            th_prev = self.transcript.peek(encode(mtype, sig=b"", mac=f["mac"], prev_key_type=f["prev_key_type"],
                                                  prev_pub=f["prev_pub"], prev_sig=b""))
            try:
                load_public_key(f["prev_key_type"], f["prev_pub"])
            except ProtocolError:
                return self._reject("invalid previous public key", self.did), None
            prev_id = device_id(f["prev_key_type"], f["prev_pub"]).hex()
            if prev_id == self.did or not verify(f["prev_key_type"], f["prev_pub"], f["prev_sig"],
                                                 sig_input(b"device succession", th_prev)):
                return self._reject("bad succession signature", self.did), None
        th3 = self.transcript.absorb(data)
        w0 = winding.enrollment(self.token, self.z, th3)
        with self.t.ledger.transaction():
            tok = self.t.ledger.get_token(self.tid)
            if tok["used_by"] and tok["used_by"] != self.did:
                return self._reject("enrollment token already used", self.did), None
            now = time.time()
            self.t.ledger.put_device(DeviceRecord(self.did, h["key_type"], h["device_pub"], self.suite, ACTIVE,
                                                  0, w0, None, None, False, self.tid, now, now, None))
            self.t.ledger.drop_checkpoint(self.did)
            self.t.ledger.use_token(self.tid, self.did)
            services = set(tok["services"])
            detail = {"key_type": KEY_TYPE_NAMES[h["key_type"]], "suite": self.suite, "token": self.tid[:8],
                      "peer": self.peer}
            if prev_id:
                detail["replaces"] = prev_id
                self.t.ledger.put_succession(self.did, prev_id, f["prev_key_type"], f["prev_pub"])
                old = self.t.ledger.get_device(prev_id)
                if old and old.status == ACTIVE:        # a key rotation with the same owner
                    services |= set(self.t.ledger.services_of(prev_id))
                    old.status, old.note = RELEASED, f"replaced by {self.did}"
                    self.t.ledger.put_device(old)
                    self.t.ledger.drop_checkpoint(prev_id)
                    self.t.ledger.log("released", prev_id, {"reason": old.note})
            self.t.ledger.set_services(self.did, services)     # re-enrolling starts from the token's
            detail["services"] = sorted(services)
            self.t.ledger.log("enrolled", self.did, detail)
        return self._ack(0, w0)
