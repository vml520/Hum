"""The winding: a device's authentication history, counted and chained.

Each successful session turns the winding once:

    k(n+1) = k(n) + 1
    w(n+1) = HKDF(salt = w(n), ikm = Z, info = "winding advance" || transcript)

where Z is the fresh secret from that session's key exchange. HKDF is non-linear and
one-way: from w(n+1) nobody can work back to w(n), and nobody can compute w(n+1) without
both w(n) and Z, which only the two ends of that session know. So the current winding state
is proof of the device's whole history with the Target.

To authenticate, a device proves two things:
    who it is            a signature with its identity key (anchor)
    where it stands      a MAC with its current winding state w(n), over the transcript

If an identity is ever copied, the copy and the original can each authenticate once from the
same state, after which their histories differ. The next time the other one authenticates,
its winding doesn't match and the Target sees the fork (see target.py).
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
