"""Cryptographic building blocks, all standard primitives from the `cryptography` package:
hashing, HKDF and HMAC, the transcript, identity keys and each cipher suite's key exchange
(SPEC §5.1-5.3)."""
from __future__ import annotations

import hashlib
import hmac as _hmac
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .wire import ProtocolError

PROTOCOL = b"hum/1"

# ------------------------------------------------------------------ hashing, KDF, MAC

def sha256(*parts: bytes) -> bytes:
    h = hashlib.sha256()
    for p in parts:
        h.update(p)
    return h.digest()


def hkdf(ikm: bytes, salt: bytes, info: bytes, length: int = 32) -> bytes:
    """HKDF-SHA256 (RFC 5869)."""
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=PROTOCOL + b" " + info).derive(ikm)


def mac(key: bytes, data: bytes) -> bytes:
    """HMAC-SHA256."""
    return _hmac.new(key, data, hashlib.sha256).digest()


def mac_equal(a: bytes, b: bytes) -> bool:
    return _hmac.compare_digest(a, b)


# ------------------------------------------------------------------ transcript

class Transcript:
    """A running hash of the handshake messages. Signatures and MACs cover it, which binds them
    to this conversation."""

    def __init__(self, label: bytes):
        self.h = sha256(PROTOCOL + b" transcript " + label)

    def peek(self, msg: bytes) -> bytes:
        return sha256(self.h, len(msg).to_bytes(4, "big"), msg)

    def absorb(self, msg: bytes) -> bytes:
        self.h = self.peek(msg)
        return self.h


def sig_input(role: bytes, transcript_hash: bytes) -> bytes:
    """What gets signed: a role label, so a signature counts only for its own step, and a hash."""
    return PROTOCOL + b" sig " + role + b"\x00" + transcript_hash


# ------------------------------------------------------------------ identity keys

ED25519 = 1
P256 = 2
KEY_TYPE_NAMES = {ED25519: "ed25519", P256: "p256"}
KEY_TYPES = {name: key_type for key_type, name in KEY_TYPE_NAMES.items()}


def load_public_key(key_type: int, raw: bytes):
    try:
        if key_type == ED25519:
            if len(raw) != 32:
                raise ValueError
            return Ed25519PublicKey.from_public_bytes(raw)
        if key_type == P256:
            if len(raw) != 65:
                raise ValueError
            return ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), raw)
    except ValueError:
        raise ProtocolError("invalid public key") from None
    raise ProtocolError(f"unknown key type {key_type}")


def public_key_bytes(pub) -> bytes:
    """Raw bytes for Ed25519 and X25519 keys, an uncompressed point for P-256."""
    if isinstance(pub, (Ed25519PublicKey, X25519PublicKey)):
        return pub.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return pub.public_bytes(serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)


def verify(key_type: int, pub_raw: bytes, sig: bytes, msg: bytes) -> bool:
    try:
        pub = load_public_key(key_type, pub_raw)
        if key_type == ED25519:
            pub.verify(sig, msg)
        else:
            pub.verify(sig, msg, ec.ECDSA(hashes.SHA256()))
        return True
    except (InvalidSignature, ProtocolError, ValueError):
        return False


def device_id(key_type: int, pub_raw: bytes) -> bytes:
    """A hash of the public key, so only the key's holder can claim the ID."""
    return sha256(PROTOCOL + b" device id", bytes([key_type]), pub_raw)[:16]


# ------------------------------------------------------------------ key exchange suites

@dataclass(frozen=True)
class Suite:
    id: int
    name: str
    aead: type


SUITES = {
    1: Suite(1, "HUM_X25519_CHACHA20POLY1305_SHA256", ChaCha20Poly1305),
    2: Suite(2, "HUM_P256_AES256GCM_SHA256", AESGCM),
    3: Suite(3, "HUM_X25519MLKEM768_CHACHA20POLY1305_SHA256", ChaCha20Poly1305),
}
SUITE_ALIASES = {"x25519": 1, "p256": 2, "pq": 3, "hybrid": 3}


def get_suite(suite_id: int) -> Suite:
    try:
        return SUITES[suite_id]
    except KeyError:
        raise ProtocolError(f"unknown cipher suite {suite_id}") from None


def _x25519_pub(raw: bytes) -> X25519PublicKey:
    if len(raw) != 32:
        raise ProtocolError("invalid X25519 key share")
    return X25519PublicKey.from_public_bytes(raw)


def _x25519(priv: X25519PrivateKey, raw: bytes) -> bytes:
    try:
        return priv.exchange(_x25519_pub(raw))          # raises on an all-zero result
    except ValueError:
        raise ProtocolError("invalid X25519 key share") from None


def _p256(priv, raw: bytes) -> bytes:
    if len(raw) != 65:
        raise ProtocolError("invalid P-256 key share")
    try:
        return priv.exchange(ec.ECDH(), ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), raw))
    except ValueError:
        raise ProtocolError("invalid P-256 key share") from None


def _mlkem():
    from cryptography.hazmat.primitives.asymmetric import mlkem   # loaded only for suite 3
    return mlkem


def kx_start(suite_id: int):
    """Source side: make an ephemeral key share. Returns (private state, share bytes)."""
    get_suite(suite_id)
    if suite_id == 2:
        priv = ec.generate_private_key(ec.SECP256R1())
        return priv, public_key_bytes(priv.public_key())
    x = X25519PrivateKey.generate()
    xpub = public_key_bytes(x.public_key())
    if suite_id == 1:
        return x, xpub
    k = _mlkem().MLKEM768PrivateKey.generate()
    return (x, k), xpub + k.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def kx_respond(suite_id: int, share: bytes):
    """Target side: answer the Source's share. Returns (share back, shared secret Z)."""
    get_suite(suite_id)
    if suite_id == 2:
        priv = ec.generate_private_key(ec.SECP256R1())
        return public_key_bytes(priv.public_key()), _p256(priv, share)
    x = X25519PrivateKey.generate()
    xpub = public_key_bytes(x.public_key())
    if suite_id == 1:
        return xpub, _x25519(x, share)
    if len(share) != 32 + 1184:
        raise ProtocolError("invalid hybrid key share")
    z1 = _x25519(x, share[:32])
    try:
        ek = _mlkem().MLKEM768PublicKey.from_public_bytes(share[32:])
        z2, ct = ek.encapsulate()
    except ValueError:
        raise ProtocolError("invalid ML-KEM key share") from None
    return xpub + ct, z1 + z2


def kx_finish(suite_id: int, state, share_back: bytes) -> bytes:
    """Source side: combine the Target's answer into the shared secret Z."""
    if suite_id == 2:
        return _p256(state, share_back)
    if suite_id == 1:
        return _x25519(state, share_back)
    if len(share_back) != 32 + 1088:
        raise ProtocolError("invalid hybrid key share")
    x, k = state
    z1 = _x25519(x, share_back[:32])
    try:
        z2 = k.decapsulate(share_back[32:])
    except ValueError:
        raise ProtocolError("invalid ML-KEM ciphertext") from None
    return z1 + z2
