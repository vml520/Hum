"""Identity anchors: where a device's (or a Target's) private key lives.

An anchor does exactly two things: give out its public key, and sign. The private key never
leaves it. Hum's security depends on how well the anchor protects that key:

    SoftwareAnchor   a key file on disk (`device.key`, mode 0600). Anyone who can read the file
                     can copy the identity, so use it for development, for Targets on protected
                     servers, and for devices with no secure hardware. The winding still
                     detects a copied identity the first time both copies are used.

    TpmAnchor        an ECDSA P-256 key generated inside a TPM 2.0 as non-exportable
                     (`device.tpmkey`). The file holds only the blob the TPM encrypted for
                     itself: copied anywhere else it is useless, so the identity cannot be
                     copied at all. See tpm.py.

Any object with `kind`, `key_type`, `public_bytes()` and `sign(msg)` works as an anchor, which
is how other hardware (secure elements, HSMs) plugs in.
"""
from __future__ import annotations

import base64
import json
import os
import tempfile
from pathlib import Path

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

from . import tpm as _tpm
from .crypto import ED25519, P256, public_key_bytes, sha256, verify

ANCHOR_KINDS = ("software", "tpm")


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


class TpmAnchor:
    """An identity key that lives in a TPM 2.0. The key is created by the TPM with fixedTPM and
    fixedParent set, so the TPM will never export it; Hum keeps only the TPM-encrypted blob,
    which loads into the TPM that made it and nowhere else. Every signature is checked against
    the public key before it is used, so a faulty or substituted TPM can't slip one through."""
    kind = "tpm"
    key_type = P256

    def __init__(self, public: bytes, private: bytes, parent: str = "owner", tpm=None, owner_auth: bytes = b""):
        info = _tpm.parse_ecc_public(public)
        _tpm.check_identity_key(info)
        self._public, self._private, self.parent = public, private, parent
        self._point = info.point()
        self.tpm = _tpm.resolve_tcti(tpm)
        self._owner_auth = owner_auth

    @classmethod
    def generate(cls, tpm=None, parent: str = "owner", owner_auth: bytes = b"") -> "TpmAnchor":
        with _tpm.Tpm(tpm) as t:
            public, private = t.create_identity_key(parent, owner_auth)
            anchor = cls(public, private, parent, t.tcti, owner_auth)
        anchor.sign(b"hum/1 anchor self-test")          # the key must load and sign before anyone relies on it
        return anchor

    @classmethod
    def load(cls, path, tpm=None, owner_auth: bytes = b"") -> "TpmAnchor":
        info = json.loads(Path(path).read_text())
        if info.get("hum_tpm_key") != 1:
            raise ValueError(f"{path} is not a Hum TPM key file")
        return cls(base64.b64decode(info["public"]), base64.b64decode(info["private"]), info.get("parent", "owner"),
                   _tpm.resolve_tcti(tpm, info.get("tpm")), owner_auth)

    def save(self, path) -> None:
        write_private(Path(path), json.dumps({
            "hum_tpm_key": 1, "tpm": self.tpm, "parent": self.parent,
            "public": base64.b64encode(self._public).decode(), "private": base64.b64encode(self._private).decode(),
            "note": "Encrypted by the TPM that created it; loads into no other TPM."}, indent=2).encode())

    def public_bytes(self) -> bytes:
        return self._point

    def sign(self, msg: bytes) -> bytes:
        with _tpm.Tpm(self.tpm) as t:
            handle = t.load(self._public, self._private, self.parent, self._owner_auth)
            r, s = t.sign(handle, sha256(msg))
        sig = encode_dss_signature(r, s)
        if not verify(P256, self._point, sig, msg):
            raise _tpm.TpmError("the TPM's signature does not match this key")
        return sig


# ------------------------------------------------------------------ choosing and finding anchors
def new_anchor(kind: str = "software", key_type=None, tpm=None):
    """A fresh identity: kind "software" (Ed25519 unless key_type says P-256) or "tpm" (P-256)."""
    if kind == "software":
        return SoftwareAnchor.generate(key_type or ED25519)
    if kind == "tpm":
        if key_type not in (None, P256):
            raise ValueError("a TPM 2.0 anchor signs with ECDSA P-256: use key type p256")
        return TpmAnchor.generate(tpm)
    raise ValueError(f"unknown anchor {kind!r}: choose from {', '.join(ANCHOR_KINDS)}")


def anchor_path(directory, stem: str, anchor) -> Path:
    """Where an anchor's file goes: STEM.key for software keys, STEM.tpmkey for TPM keys."""
    return Path(directory) / (stem + (".tpmkey" if anchor.kind == "tpm" else ".key"))


def anchor_exists(directory, stem: str) -> bool:
    d = Path(directory)
    return (d / f"{stem}.key").exists() or (d / f"{stem}.tpmkey").exists()


def load_anchor(directory, stem: str, tpm=None):
    d = Path(directory)
    if (d / f"{stem}.tpmkey").exists():
        return TpmAnchor.load(d / f"{stem}.tpmkey", tpm)
    return SoftwareAnchor.load(d / f"{stem}.key")
