"""The winding: a device's authentication history (SPEC §3, §5.6).

Each session turns it once: k becomes k + 1 and w becomes HKDF(salt = w, ikm = Z,
"winding advance" || transcript), where Z is the session's key-exchange secret. The state is
one-way and needs Z, so it proves the device's history; a copied identity soon has a second
history, which the Target detects as a fork (SPEC §5.9).
"""
from __future__ import annotations

from dataclasses import dataclass

from .crypto import hkdf, mac


@dataclass(frozen=True)
class Winding:
    k: int          # how many times the winding has turned (sessions completed)
    w: bytes        # the 32-byte winding state


def proof(w: bytes, transcript_hash: bytes) -> bytes:
    """MAC proving knowledge of the winding state w, bound to this exact handshake."""
    return mac(hkdf(w, b"", b"winding proof"), transcript_hash)


def advance(w: bytes, z: bytes, transcript_hash: bytes) -> bytes:
    """The next winding state: one-way, and impossible without this session's secret Z."""
    return hkdf(z, w, b"winding advance " + transcript_hash)


def enrollment(token: bytes, z: bytes, transcript_hash: bytes) -> bytes:
    """The first winding state, made at enrollment from the one-time token and the session."""
    return hkdf(z, token, b"enrollment winding " + transcript_hash)


def token_proof(token: bytes, transcript_hash: bytes) -> bytes:
    """MAC proving knowledge of the enrollment token, bound to this handshake."""
    return mac(hkdf(token, b"", b"token proof"), transcript_hash)
