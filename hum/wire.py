"""Hum wire format.

Every message is

    b"HUM" | version (1 byte) | type (1 byte) | fields

and every message type has a fixed list of fields, so a message has exactly one encoding.
That matters because signatures and MACs are computed over encoded bytes: there is never a
second way to write the same message.

Field kinds:
    u8      one byte
    u64     8 bytes, big-endian
    fixed:n exactly n bytes
    var     2-byte length + up to MAX_VAR bytes   (keys, signatures)
    blob    4-byte length + up to MAX_BLOB bytes  (encrypted application records)
"""
from __future__ import annotations

import struct
from enum import IntEnum

MAGIC = b"HUM"
VERSION = 1
MAX_VAR = 2048
MAX_BLOB = 65536 + 16


class ProtocolError(Exception):
    """A message is malformed, out of place, or fails verification."""


class Msg(IntEnum):
    ENROLL_HELLO = 1   # Source -> Target: first contact, with enrollment token id and device key
    HELLO = 2           # Source -> Target: start a session
    CHALLENGE = 3       # Target -> Source: ephemeral key, challenge nonce, Target signature
    ENROLL_PROOF = 4   # Source -> Target: device signature + token MAC
    PROOF = 5           # Source -> Target: winding count, device signature + winding MAC
    ACK = 6             # Target -> Source: signed State Acknowledgment (the new winding count)
    REJECT = 7          # Target -> Source: generic refusal
    RECORD = 8          # either way: an encrypted application record
    RESUME = 9          # Source -> Target: resume from a Checkpoint Token (instead of HELLO)
    RESUME_PROOF = 10   # Source -> Target: winding count, checkpoint binder + winding MAC (no signature)
    CHECKPOINT = 11     # Target -> Source, inside the session at Sign-off: signed Checkpoint Token
    SUCCESSION_PROOF = 12  # Source -> Target: ENROLL_PROOF plus a signature by the key this one replaces


SCHEMA = {
    Msg.ENROLL_HELLO: (("suite", "u8"), ("key_type", "u8"), ("device_pub", "var"),
                        ("token_id", ("fixed", 16)), ("eph", "var"), ("nonce", ("fixed", 32))),
    Msg.HELLO: (("suite", "u8"), ("device_id", ("fixed", 16)), ("eph", "var"), ("nonce", ("fixed", 32))),
    Msg.CHALLENGE: (("eph", "var"), ("nonce", ("fixed", 32)), ("sig", "var")),
    Msg.ENROLL_PROOF: (("sig", "var"), ("mac", ("fixed", 32))),
    Msg.PROOF: (("k", "u64"), ("flags", "u8"), ("sig", "var"), ("mac", ("fixed", 32))),
    Msg.ACK: (("k", "u64"), ("sig", "var")),
    Msg.REJECT: (("code", "u8"),),
    Msg.RECORD: (("seq", "u64"), ("data", "blob")),
    Msg.RESUME: (("suite", "u8"), ("device_id", ("fixed", 16)), ("ticket", ("fixed", 16)), ("eph", "var"),
                 ("nonce", ("fixed", 32))),
    Msg.RESUME_PROOF: (("k", "u64"), ("flags", "u8"), ("binder", ("fixed", 32)), ("mac", ("fixed", 32))),
    Msg.CHECKPOINT: (("ticket", ("fixed", 16)), ("k", "u64"), ("expires", "u64"), ("sig", "var")),
    Msg.SUCCESSION_PROOF: (("sig", "var"), ("mac", ("fixed", 32)), ("prev_key_type", "u8"), ("prev_pub", "var"),
                           ("prev_sig", "var")),
}

# REJECT codes are deliberately coarse: a refused party learns nothing about why.
REJECT_RETRY_LATER = 1   # rate limited
REJECT_DENIED = 2        # anything else

# PROOF flags
FLAG_RETRY = 1           # "my last attempt from this winding state was never acknowledged"


def encode(mtype: Msg, **fields) -> bytes:
    out = bytearray(MAGIC + bytes([VERSION, int(mtype)]))
    schema = SCHEMA[mtype]
    if set(fields) != {name for name, _ in schema}:
        raise ProtocolError(f"fields for {mtype.name} must be exactly {[n for n, _ in schema]}")
    for name, kind in schema:
        v = fields[name]
        if kind == "u8":
            if not 0 <= v <= 0xFF:
                raise ProtocolError(f"{name} out of range")
            out.append(v)
        elif kind == "u64":
            if not 0 <= v < 2 ** 64:
                raise ProtocolError(f"{name} out of range")
            out += struct.pack(">Q", v)
        elif kind == "var":
            v = bytes(v)
            if len(v) > MAX_VAR:
                raise ProtocolError(f"{name} too long")
            out += struct.pack(">H", len(v)) + v
        elif kind == "blob":
            v = bytes(v)
            if len(v) > MAX_BLOB:
                raise ProtocolError(f"{name} too long")
            out += struct.pack(">I", len(v)) + v
        else:
            v = bytes(v)
            if len(v) != kind[1]:
                raise ProtocolError(f"{name} must be {kind[1]} bytes")
            out += v
    return bytes(out)


def decode(data: bytes, expect: Msg | tuple | None = None) -> tuple[Msg, dict]:
    """Parse a message strictly: right magic and version, a known type, every field
    present and in range, and no bytes left over."""
    data = bytes(data)
    if len(data) < 5 or data[:3] != MAGIC:
        raise ProtocolError("not a Hum message")
    if data[3] != VERSION:
        raise ProtocolError(f"unsupported version {data[3]}")
    try:
        mtype = Msg(data[4])
    except ValueError:
        raise ProtocolError(f"unknown message type {data[4]}") from None
    if expect is not None:
        allowed = expect if isinstance(expect, tuple) else (expect,)
        if mtype not in allowed:
            raise ProtocolError(f"expected {'/'.join(m.name for m in allowed)}, got {mtype.name}")
    pos, out = 5, {}

    def take(n):
        nonlocal pos
        if pos + n > len(data):
            raise ProtocolError("message truncated")
        b = data[pos:pos + n]
        pos += n
        return b

    for name, kind in SCHEMA[mtype]:
        if kind == "u8":
            out[name] = take(1)[0]
        elif kind == "u64":
            out[name] = struct.unpack(">Q", take(8))[0]
        elif kind == "var":
            n = struct.unpack(">H", take(2))[0]
            if n > MAX_VAR:
                raise ProtocolError(f"{name} too long")
            out[name] = take(n)
        elif kind == "blob":
            n = struct.unpack(">I", take(4))[0]
            if n > MAX_BLOB:
                raise ProtocolError(f"{name} too long")
            out[name] = take(n)
        else:
            out[name] = take(kind[1])
    if pos != len(data):
        raise ProtocolError("trailing bytes after message")
    return mtype, out
