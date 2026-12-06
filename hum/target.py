"""The Target: issues enrollment tokens, verifies Sources, keeps the ledger, opens sessions.

Message handling is "sans-IO": TargetHandshake takes bytes in and gives bytes out, so the
same logic runs over TCP (net.py), any other transport, or directly in tests.

Winding rule (see winding.py). The ledger keeps each device's current winding (k, w) and the
one before it. A device may prove either:
    the current state   -> normal session
    the previous state  -> only together with the RETRY flag, which the device sets when its
                           last attempt from that state was never acknowledged (power loss,
                           dropped connection). We accept once more from that state.
Anything else, from a party holding the device's identity key, means two histories exist for
one identity: a copy has been made. That is a fork, and the device is quarantined until an
operator releases it and it is enrolled again. (An honest device presenting the previous
state without the RETRY flag never tried to advance, so someone else did.)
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

from . import winding
from .anchors import anchor_exists, anchor_path, load_anchor, new_anchor, write_private
from .crypto import (KEY_TYPE_NAMES, Transcript, device_id, get_suite, kx_respond,
                     load_public_key, mac_equal, sig_input, verify)
from .ledger import ACTIVE, QUARANTINED, RELEASED, DeviceRecord, Ledger
from .session import Session, derive_keys
from .wire import FLAG_RETRY, REJECT_DENIED, REJECT_RETRY_LATER, Msg, ProtocolError, decode, encode

BUNDLE_PREFIX = "hum1-"


@dataclass
class Policy:
    max_failures: int = 10        # failed attempts allowed per window, per network peer
    failure_window: float = 60.0  # seconds
    cooldown: float = 300.0       # seconds blocked after too many failures
    handshake_timeout: float = 30.0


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

    def issue_token(self, suite: int = 1, hours: float = 24, label: str = "", address: str = "") -> str:
        """Make a one-time enrollment bundle for one device. It contains a secret: deliver it
        to the device privately (factory provisioning, a USB stick, a secure channel)."""
        get_suite(suite)
        secret = os.urandom(32)
        tid = self.ledger.add_token(secret, suite, hours, label)
        bundle = {"v": 1, "address": address, "suite": suite, "target_key_type": self.anchor.key_type,
                  "target_pub": base64.b64encode(self.anchor.public_bytes()).decode(),
                  "token_id": tid, "token": base64.b64encode(secret).decode(), "expires": time.time() + hours * 3600}
        return BUNDLE_PREFIX + base64.urlsafe_b64encode(json.dumps(bundle).encode()).decode().rstrip("=")

    def release(self, did: str, reason: str = "") -> None:
        """Clear a quarantined (or any) device. It must enroll again with a new token."""
        d = self.ledger.get_device(did)
        if not d:
            raise KeyError(did)
        with self.ledger.transaction():
            d.status, d.note = RELEASED, reason or "released by operator"
            self.ledger.put_device(d)
            self.ledger.log("released", did, {"reason": d.note})

    def handshake(self, peer: str = "") -> "TargetHandshake":
        return TargetHandshake(self, peer)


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
            mtype, f = decode(data, (Msg.HELLO, Msg.ENROLL_HELLO))
            reply = self._session_hello(data, f) if mtype == Msg.HELLO else self._enroll_hello(data, f)
            return reply, None
        if self.state == "challenged":
            if self.t.clock() - self.started > self.t.policy.handshake_timeout:
                return self._reject("handshake timed out", self.did, count=False), None
            if self.mode == "session":
                return self._session_proof(data)
            return self._enroll_proof(data)
        raise ProtocolError("handshake already finished")

    # -------------------------------------------------------------- helpers
    def _reject(self, reason: str, did: Optional[str], code: int = REJECT_DENIED, count: bool = True) -> bytes:
        self.state = "failed"
        # Failures count against the peer's address only. Counting them against the device
        # ID too would let anyone who knows a device's ID lock it out by failing in its name.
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
        return msg, Session(self.suite, derive_keys(self.z, w_new, th4), False, bytes.fromhex(self.did), k)

    def _proof_th(self, mtype: Msg, f: dict) -> tuple:
        """Transcript hashes for a proof: th_mac (what the MAC covers) and th_sig (what the
        signature covers: everything including the MAC)."""
        if mtype == Msg.PROOF:
            th_mac = self.transcript.peek(encode(mtype, k=f["k"], flags=f["flags"], sig=b"", mac=bytes(32)))
            th_sig = self.transcript.peek(encode(mtype, k=f["k"], flags=f["flags"], sig=b"", mac=f["mac"]))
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
                dev.status = QUARANTINED
                dev.note = f"fork: presented winding {f['k']}, ledger at {dev.k} (previous {dev.prev_k})"
                self.t.ledger.put_device(dev)
                self.t.ledger.log("fork detected", self.did, {"presented_k": f["k"], "ledger_k": dev.k,
                                                               "previous_k": dev.prev_k, "peer": self.peer})
                self.state = "failed"
                return encode(Msg.REJECT, code=REJECT_DENIED), None
            k_new, w_new = base[0] + 1, winding.advance(base[1], self.z, th3)
            dev.prev_k, dev.prev_w = base
            dev.k, dev.w = k_new, w_new
            dev.confirmed, dev.last_seen, dev.sessions = True, time.time(), dev.sessions + 1
            self.t.ledger.put_device(dev)
            self.t.ledger.log(kind, self.did, {"k": k_new, "peer": self.peer})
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
        mtype, f = decode(data, Msg.ENROLL_PROOF)
        th, th_sig = self._proof_th(mtype, f)
        h = self.hello_fields
        if not verify(h["key_type"], h["device_pub"], f["sig"], sig_input(b"device enrollment", th_sig)):
            return self._reject("bad device signature", self.did), None
        if not mac_equal(f["mac"], winding.token_proof(self.token, th)):
            return self._reject("bad enrollment token proof", self.did), None
        th3 = self.transcript.absorb(data)
        w0 = winding.enrollment(self.token, self.z, th3)
        with self.t.ledger.transaction():
            tok = self.t.ledger.get_token(self.tid)
            if tok["used_by"] and tok["used_by"] != self.did:
                return self._reject("enrollment token already used", self.did), None
            now = time.time()
            self.t.ledger.put_device(DeviceRecord(self.did, h["key_type"], h["device_pub"], self.suite, ACTIVE,
                                                  0, w0, None, None, False, self.tid, now, now, 0, None))
            self.t.ledger.use_token(self.tid, self.did)
            self.t.ledger.log("enrolled", self.did, {"key_type": KEY_TYPE_NAMES[h["key_type"]], "suite": self.suite,
                                                    "token": self.tid[:8], "peer": self.peer})
        return self._ack(0, w0)
