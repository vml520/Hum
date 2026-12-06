"""The encrypted channel after a handshake, and the secrets derived from it (SPEC §5.6, §5.13).

Each direction has its own key and IV. A record must carry exactly the next sequence number,
and its nonce is IV XOR sequence number, as in TLS 1.3.
"""
from __future__ import annotations

import hashlib
from typing import Union

from .crypto import get_suite, hkdf, mac
from .wire import Msg, ProtocolError, decode, encode

MAX_RECORDS = 2 ** 48
RECORD_AAD = b"hum/1 record"


def derive_keys(z: bytes, w_new: bytes, transcript_hash: bytes) -> dict:
    okm = hkdf(z + w_new, transcript_hash, b"session keys", 88)
    return {"s2t_key": okm[0:32], "t2s_key": okm[32:64], "s2t_iv": okm[64:76], "t2s_iv": okm[76:88],
            # Roots of Checkpoint Tokens and of export(); never used to encrypt.
            "resumption_master": hkdf(z + w_new, transcript_hash, b"resumption master"),
            "exporter_master": hkdf(z + w_new, transcript_hash, b"exporter master"),
            "binding": transcript_hash}


MAX_EXPORT = 255 * 32          # the most HKDF-SHA256 can expand


def export_key(exporter_master: bytes, label: Union[str, bytes], context: bytes = b"", length: int = 32) -> bytes:
    """Exporter output, as in TLS 1.3 (RFC 8446 §7.5); see Session.export."""
    if isinstance(label, str):
        label = label.encode()
    if not 1 <= len(label) <= 255:
        raise ValueError("an exporter label must be 1 to 255 bytes")
    if not 1 <= length <= MAX_EXPORT:
        raise ValueError(f"an exporter can give 1 to {MAX_EXPORT} bytes")
    secret = hkdf(exporter_master, b"", b"exporter " + label)
    info = b"exporter output " + length.to_bytes(2, "big") + hashlib.sha256(bytes(context)).digest()
    return hkdf(secret, b"", info, length)


# ------------------------------------------------------------------ Sign-off and resumption
def checkpoint_secret(resumption_master: bytes, ticket: bytes) -> bytes:
    """The secret behind a Checkpoint Token; both ends derive it, so it never travels."""
    return hkdf(resumption_master, ticket, b"checkpoint secret")


def resumption_binder(secret: bytes, transcript_hash: bytes) -> bytes:
    """In a resumed session this MAC takes the place of the device's signature."""
    return mac(hkdf(secret, b"", b"resumption binder"), transcript_hash)


class Session:
    def __init__(self, suite_id: int, keys: dict, is_source: bool, device_id: bytes, k: int):
        aead = get_suite(suite_id).aead
        if is_source:
            self._send, self._send_iv = aead(keys["s2t_key"]), keys["s2t_iv"]
            self._recv, self._recv_iv = aead(keys["t2s_key"]), keys["t2s_iv"]
        else:
            self._send, self._send_iv = aead(keys["t2s_key"]), keys["t2s_iv"]
            self._recv, self._recv_iv = aead(keys["s2t_key"]), keys["s2t_iv"]
        self.device_id = device_id
        self.k = k                    # the winding count this session was opened at
        self.suite = suite_id
        self.binding = keys["binding"]                      # final handshake transcript hash
        self.resumption_master = keys["resumption_master"]
        self._exporter_master = keys["exporter_master"]
        self.resumed = False          # opened from a Checkpoint Token instead of a signature
        self._send_seq = 0
        self._recv_seq = 0
        self.closed = False

    def export(self, label: Union[str, bytes], context: bytes = b"", length: int = 32) -> bytes:
        """Keying material for the application, the same at both ends of this session only.
        `label` names the purpose (e.g. "myapp mqtt psk"); `context` binds it to anything else."""
        return export_key(self._exporter_master, label, context, length)

    @staticmethod
    def _nonce(iv: bytes, seq: int) -> bytes:
        return bytes(a ^ b for a, b in zip(iv, seq.to_bytes(12, "big")))

    def seal(self, plaintext: bytes) -> bytes:
        if self.closed or self._send_seq >= MAX_RECORDS:
            raise ProtocolError("session closed")
        seq = self._send_seq
        self._send_seq += 1
        aad = RECORD_AAD + seq.to_bytes(8, "big")
        return encode(Msg.RECORD, seq=seq, data=self._send.encrypt(self._nonce(self._send_iv, seq), plaintext, aad))

    def open(self, record: bytes) -> bytes:
        if self.closed:
            raise ProtocolError("session closed")
        _, f = decode(record, Msg.RECORD)
        if f["seq"] != self._recv_seq:
            self.closed = True
            raise ProtocolError("record out of sequence (replayed, dropped or reordered)")
        aad = RECORD_AAD + f["seq"].to_bytes(8, "big")
        try:
            pt = self._recv.decrypt(self._nonce(self._recv_iv, f["seq"]), f["data"], aad)
        except Exception:
            self.closed = True
            raise ProtocolError("record failed authentication") from None
        self._recv_seq += 1
        return pt
