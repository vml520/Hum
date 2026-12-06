"""The Source: a headless device that enrolls with a Target and then proves itself each session.

A device directory holds:
    device.key    the identity key, with a software anchor (mode 0600), or
    device.tpmkey the TPM-encrypted identity key, with a TPM anchor (useless on any other TPM)
    device.json   cipher suite, the Target's pinned public key and address, and the current
                  winding (k, w)

The Target's public key comes from the enrollment bundle and is pinned: a Target that can't
sign with that key is refused before the device reveals anything. A new winding state is
saved (atomically) only after the Target's signed acknowledgment arrives; if anything goes
wrong before that, the device keeps its previous state, which the Target accepts once more.
"""
from __future__ import annotations

import base64
import json
import os
import time
from pathlib import Path
from typing import Optional

from . import winding

try:
    import fcntl
except ImportError:          # Windows: fall back to a per-process lock
    fcntl = None
_LOCAL_LOCKS: set = set()
from .anchors import anchor_path, load_anchor, new_anchor, write_private
from .crypto import KEY_TYPE_NAMES, Transcript, device_id, get_suite, kx_finish, kx_start, sig_input, verify
from .session import Session, derive_keys
from .target import BUNDLE_PREFIX
from .wire import FLAG_RETRY, Msg, ProtocolError, decode, encode


class DeviceBusy(Exception):
    """Another handshake for this device is already running. Each handshake reads and then
    replaces the winding state, so a device runs one at a time; try again when it finishes."""


class _HandshakeLock:
    """An exclusive, non-blocking lock on the device directory for one handshake."""

    def __init__(self, directory: Path):
        self.path = Path(directory) / ".handshake.lock"
        self.fd = None

    def acquire(self) -> None:
        key = str(self.path.resolve())
        if key in _LOCAL_LOCKS:
            raise DeviceBusy("a handshake for this device is already in progress")
        if fcntl:
            fd = os.open(self.path, os.O_CREAT | os.O_RDWR, 0o600)
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            except OSError:
                os.close(fd)
                raise DeviceBusy("a handshake for this device is already in progress") from None
            self.fd = fd
        _LOCAL_LOCKS.add(key)

    def release(self) -> None:
        _LOCAL_LOCKS.discard(str(self.path.resolve()))
        if self.fd is not None:
            fcntl.flock(self.fd, fcntl.LOCK_UN)
            os.close(self.fd)
            self.fd = None


class Rejected(Exception):
    """The Target refused (code 1: try again later; 2: denied)."""
    def __init__(self, code: int):
        super().__init__("Target asked to try again later" if code == 1 else "Target refused the device")
        self.code = code


def parse_bundle(bundle: str) -> dict:
    bundle = bundle.strip()
    if not bundle.startswith(BUNDLE_PREFIX):
        raise ValueError("not a Hum enrollment bundle")
    raw = bundle[len(BUNDLE_PREFIX):]
    b = json.loads(base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4)))
    if b.get("v") != 1:
        raise ValueError("unsupported bundle version")
    return {"address": b["address"], "suite": int(b["suite"]), "target_key_type": int(b["target_key_type"]),
            "target_pub": base64.b64decode(b["target_pub"]), "token_id": bytes.fromhex(b["token_id"]),
            "token": base64.b64decode(b["token"]), "expires": float(b["expires"])}


class Device:
    def __init__(self, directory, anchor, state: dict):
        self.dir = Path(directory)
        self.anchor = anchor
        self.state = state

    # -------------------------------------------------------------- files
    @classmethod
    def create(cls, directory, bundle: str, key_type=None, anchor="software", tpm=None) -> tuple:
        """Make a new device identity for an enrollment bundle. Returns (device, token info);
        the token is kept in memory only and used by the enrollment handshake.

        anchor: "software" (a key file; Ed25519 unless key_type is P-256), "tpm" (a key inside
        the TPM 2.0 at `tpm`, see tpm.py), or a ready anchor object, which the caller keeps."""
        b = parse_bundle(bundle)
        get_suite(b["suite"])
        d = Path(directory)
        if (d / "device.json").exists():
            raise FileExistsError(f"{d} already holds a device")
        if anchor is None or isinstance(anchor, str):
            anchor = new_anchor(anchor or "software", key_type, tpm)
            anchor.save(anchor_path(d, "device", anchor))
        state = {"hum": 1, "suite": b["suite"], "key_type": anchor.key_type,
                 "device_id": device_id(anchor.key_type, anchor.public_bytes()).hex(),
                 "target": {"key_type": b["target_key_type"], "pub": base64.b64encode(b["target_pub"]).decode(),
                            "address": b["address"]},
                 "winding": None, "created": time.time()}
        dev = cls(d, anchor, state)
        dev._save()
        return dev, {"token_id": b["token_id"], "token": b["token"]}

    @classmethod
    def load(cls, directory, anchor=None, tpm=None) -> "Device":
        """Open a device. `tpm` overrides which TPM a TPM anchor uses (see tpm.resolve_tcti)."""
        d = Path(directory)
        state = json.loads((d / "device.json").read_text())
        return cls(d, anchor or load_anchor(d, "device", tpm), state)

    def _save(self) -> None:
        write_private(self.dir / "device.json", json.dumps(self.state, indent=2).encode())

    @property
    def id(self) -> str:
        return self.state["device_id"]

    @property
    def suite(self) -> int:
        return self.state["suite"]

    @property
    def target_pub(self) -> bytes:
        return base64.b64decode(self.state["target"]["pub"])

    @property
    def winding(self) -> Optional[winding.Winding]:
        w = self.state["winding"]
        return winding.Winding(w["k"], base64.b64decode(w["w"])) if w else None

    def commit(self, k: int, w: bytes) -> None:
        """Save a new winding state (after the Target's signed acknowledgment)."""
        self.state["winding"] = {"k": k, "w": base64.b64encode(w).decode(), "pending": False}
        self._save()

    def mark_pending(self) -> bool:
        """Record, before a proof is sent, that an attempt from the current state is in flight.
        Returns whether an earlier attempt from this state was never acknowledged."""
        w = self.state["winding"]
        was = bool(w.get("pending"))
        if not was:
            w["pending"] = True
            self._save()
        return was

    # -------------------------------------------------------------- handshakes
    def enroll_handshake(self, token_info: dict) -> "SourceHandshake":
        return SourceHandshake(self, "enrollment", token_info)

    def session_handshake(self) -> "SourceHandshake":
        if not self.winding:
            raise RuntimeError("device is not enrolled yet")
        return SourceHandshake(self, "session")

    def describe(self) -> dict:
        w = self.state["winding"]
        out = {"device_id": self.id, "key": KEY_TYPE_NAMES[self.state["key_type"]], "anchor": self.anchor.kind,
               "suite": get_suite(self.suite).name, "target": self.state["target"]["address"],
               "enrolled": bool(w), "winding_count": w["k"] if w else None}
        if self.anchor.kind == "tpm":
            out["tpm"] = self.anchor.tpm
        return out


class SourceHandshake:
    """Device side of an enrollment or session handshake: hello() -> send; on_challenge(reply) -> send;
    on_ack(reply) -> Session."""

    def __init__(self, device: Device, mode: str, token_info: Optional[dict] = None):
        self.dev, self.mode, self.token_info = device, mode, token_info
        self.state = "start"
        self._lock = _HandshakeLock(device.dir)

    def _fail(self, exc: Exception):
        self.state = "failed"
        self._lock.release()
        raise exc

    def abort(self) -> None:
        """Give up on this handshake (e.g. the connection dropped); frees the device."""
        if self.state not in ("done", "failed"):
            self.state = "failed"
        self._lock.release()

    def hello(self) -> bytes:
        if self.state != "start":
            raise ProtocolError("hello already sent")
        self._lock.acquire()
        self.kx, share = kx_start(self.dev.suite)
        nonce = os.urandom(32)
        if self.mode == "enrollment":
            msg = encode(Msg.ENROLL_HELLO, suite=self.dev.suite, key_type=self.dev.anchor.key_type,
                         device_pub=self.dev.anchor.public_bytes(), token_id=self.token_info["token_id"],
                         eph=share, nonce=nonce)
        else:
            msg = encode(Msg.HELLO, suite=self.dev.suite, device_id=bytes.fromhex(self.dev.id), eph=share, nonce=nonce)
        self.transcript = Transcript(b"enrollment" if self.mode == "enrollment" else b"session")
        self.transcript.absorb(msg)
        self.state = "hello"
        return msg

    def on_challenge(self, data: bytes) -> bytes:
        return self._guarded(self._on_challenge, data)

    def on_ack(self, data: bytes) -> Session:
        return self._guarded(self._on_ack, data)

    def _guarded(self, step, data):
        """Any failure part-way through frees the device lock and ends the handshake."""
        try:
            return step(data)
        except BaseException:
            self.abort()
            raise

    def _on_challenge(self, data: bytes) -> bytes:
        if self.state != "hello":
            raise ProtocolError("unexpected challenge")
        mtype, f = decode(data, (Msg.CHALLENGE, Msg.REJECT))
        if mtype == Msg.REJECT:
            self._fail(Rejected(f["code"]))
        th = self.transcript.peek(encode(Msg.CHALLENGE, eph=f["eph"], nonce=f["nonce"], sig=b""))
        tk = self.dev.state["target"]
        if not verify(tk["key_type"], self.dev.target_pub, f["sig"], sig_input(b"target challenge", th)):
            self._fail(ProtocolError("the Target's signature is wrong: not the Target this device enrolled with"))
        self.transcript.absorb(data)
        self.z = kx_finish(self.dev.suite, self.kx, f["eph"])
        # The MAC is computed first and the signature then covers it, so nobody on the network
        # can alter the MAC without breaking the signature.
        if self.mode == "enrollment":
            th_mac = self.transcript.peek(encode(Msg.ENROLL_PROOF, sig=b"", mac=bytes(32)))
            m = winding.token_proof(self.token_info["token"], th_mac)
            th_sig = self.transcript.peek(encode(Msg.ENROLL_PROOF, sig=b"", mac=m))
            msg = encode(Msg.ENROLL_PROOF, sig=self.dev.anchor.sign(sig_input(b"device enrollment", th_sig)), mac=m)
        else:
            cur = self.dev.winding
            self.k = cur.k
            flags = FLAG_RETRY if self.dev.mark_pending() else 0     # saved before the proof leaves
            th_mac = self.transcript.peek(encode(Msg.PROOF, k=cur.k, flags=flags, sig=b"", mac=bytes(32)))
            m = winding.proof(cur.w, th_mac)
            th_sig = self.transcript.peek(encode(Msg.PROOF, k=cur.k, flags=flags, sig=b"", mac=m))
            msg = encode(Msg.PROOF, k=cur.k, flags=flags,
                         sig=self.dev.anchor.sign(sig_input(b"device proof", th_sig)), mac=m)
        self.th3 = self.transcript.absorb(msg)
        self.state = "proved"
        return msg

    def _on_ack(self, data: bytes) -> Session:
        if self.state != "proved":
            raise ProtocolError("unexpected acknowledgment")
        mtype, f = decode(data, (Msg.ACK, Msg.REJECT))
        if mtype == Msg.REJECT:
            self._fail(Rejected(f["code"]))
        want_k = 0 if self.mode == "enrollment" else self.k + 1
        th = self.transcript.peek(encode(Msg.ACK, k=f["k"], sig=b""))
        tk = self.dev.state["target"]
        if f["k"] != want_k or not verify(tk["key_type"], self.dev.target_pub, f["sig"], sig_input(b"target ack", th)):
            self._fail(ProtocolError("bad State Acknowledgment from the Target"))
        th4 = self.transcript.absorb(data)
        if self.mode == "enrollment":
            w_new = winding.enrollment(self.token_info["token"], self.z, self.th3)
        else:
            w_new = winding.advance(self.dev.winding.w, self.z, self.th3)
        try:
            self.dev.commit(want_k, w_new)               # saved before the session is used
        finally:
            self.state = "done"
            self._lock.release()
        return Session(self.dev.suite, derive_keys(self.z, w_new, th4), True, bytes.fromhex(self.dev.id), want_k)
