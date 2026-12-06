"""The encrypted channel that follows a successful enrollment or session handshake.

Keys come from the handshake: HKDF over the key-exchange secret Z and the new winding state,
salted with the final transcript hash. Each direction has its own key and IV. Every record
carries a sequence number that must be exactly the next one expected, so records can't be
replayed, dropped or reordered unnoticed. Nonces are IV XOR sequence number (as in TLS 1.3),
so a nonce is never reused under a key.
"""
from __future__ import annotations

from .crypto import get_suite, hkdf, mac
from .wire import Msg, ProtocolError, decode, encode

MAX_RECORDS = 2 ** 48
RECORD_AAD = b"hum/1 record"


def derive_keys(z: bytes, w_new: bytes, transcript_hash: bytes) -> dict:
    okm = hkdf(z + w_new, transcript_hash, b"session keys", 88)
    return {"s2t_key": okm[0:32], "t2s_key": okm[32:64], "s2t_iv": okm[64:76], "t2s_iv": okm[76:88],
            # Never used for encryption: the root of any Checkpoint Token issued at Sign-off.
            "resumption_master": hkdf(z + w_new, transcript_hash, b"resumption master"),
            "binding": transcript_hash}


# ------------------------------------------------------------------ Sign-off and resumption
def checkpoint_secret(resumption_master: bytes, ticket: bytes) -> bytes:
    """The secret behind a Checkpoint Token. Both ends derive it from the session; it never
    travels."""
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
        self.resumed = False          # opened from a Checkpoint Token instead of a signature
        self._send_seq = 0
        self._recv_seq = 0
        self.closed = False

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
