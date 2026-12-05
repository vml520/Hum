"""Identity anchors: where a device's (or a Target's) private key lives.

An anchor does exactly two things: give out its public key, and sign. The private key never
leaves it. Hum's security depends on how well the anchor protects that key:

    SoftwareAnchor   a key file on disk (mode 0600). Anyone who can read the file can copy
                     the identity, so use it for development, for Targets on protected
                     servers, and for devices with no secure hardware. The winding still
                     detects a copied identity the first time both copies are used.

    TPM 2.0 / secure element (planned for v0.2): the key is generated inside the chip as
    non-exportable and the chip signs on request, so the identity cannot be copied at all.
    Any object with `key_type`, `public_bytes()` and `sign(msg)` works as an anchor, which is
    how hardware backends plug in.
"""
from __future__ import annotations

import os
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from .crypto import ED25519, P256, public_key_bytes


def write_private(path: Path, data: bytes) -> None:
    """Write a secret file atomically, readable only by its owner."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".tmp-")
    try:
        os.chmod(tmp, 0o600)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


class SoftwareAnchor:
    kind = "software"

    def __init__(self, private_key):
        self._key = private_key
        self.key_type = ED25519 if isinstance(private_key, Ed25519PrivateKey) else P256

    @classmethod
    def generate(cls, key_type: int = ED25519) -> "SoftwareAnchor":
        if key_type == ED25519:
            return cls(Ed25519PrivateKey.generate())
        if key_type == P256:
            return cls(ec.generate_private_key(ec.SECP256R1()))
        raise ValueError(f"unknown key type {key_type}")

    @classmethod
    def load(cls, path) -> "SoftwareAnchor":
        key = serialization.load_pem_private_key(Path(path).read_bytes(), password=None)
        if not isinstance(key, (Ed25519PrivateKey, ec.EllipticCurvePrivateKey)):
            raise ValueError("unsupported key file")
        if isinstance(key, ec.EllipticCurvePrivateKey) and not isinstance(key.curve, ec.SECP256R1):
            raise ValueError("only P-256 EC keys are supported")
        return cls(key)

    def save(self, path) -> None:
        write_private(Path(path), self._key.private_bytes(
            serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))

    def public_bytes(self) -> bytes:
        return public_key_bytes(self._key.public_key())

    def sign(self, msg: bytes) -> bytes:
        if self.key_type == ED25519:
            return self._key.sign(msg)
        return self._key.sign(msg, ec.ECDSA(hashes.SHA256()))
