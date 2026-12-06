"""A small TPM 2.0 client: only the commands Hum needs to keep an identity key inside a TPM.

Hum asks the TPM to create an ECDSA P-256 signing key with the fixedTPM attribute: the private
key is generated inside the chip and can never leave it. On disk Hum stores only the blob the
TPM encrypted under its own storage key, which loads into that one TPM and no other. To
sign, Hum loads the blob and hands the TPM a SHA-256 digest.

This module builds and parses TPM 2.0 command bytes (TCG TPM 2.0 Library, Part 3). It
implements no cryptography: keys, randomness and signatures all come from the TPM. It
reaches the TPM through one of these interfaces, named with tpm2-tss's TCTI syntax:

    device:/dev/tpmrm0               a hardware or firmware TPM through the Linux kernel's
                                     resource manager (the default)
    swtpm:host=127.0.0.1,port=2321   the swtpm software TPM, for development and testing
    swtpm:path=/run/swtpm/data.sock  swtpm on a Unix socket

Choose one with the `tpm=` argument or the HUM_TPM environment variable. swtpm must be
started with `--flags startup-clear`, as the Linux kernel does for a real TPM.

The identity key has an empty authorization value and can only sign, so no secret crosses
the TPM interface. Commands therefore use a plain password session (TPM_RS_PW), and their
parameters are not encrypted.
"""
from __future__ import annotations

import os
import socket
import struct
import time
from dataclasses import dataclass

DEFAULT_TCTI = "device:/dev/tpmrm0"

# ------------------------------------------------------------------ constants (TPM 2.0 Part 2)
ST_NO_SESSIONS, ST_SESSIONS, ST_HASHCHECK = 0x8001, 0x8002, 0x8024
RH_OWNER, RH_NULL, RS_PW = 0x40000001, 0x40000007, 0x40000009
CC_CREATE_PRIMARY, CC_CREATE, CC_LOAD, CC_SIGN = 0x131, 0x153, 0x157, 0x15D
CC_FLUSH_CONTEXT, CC_GET_CAPABILITY = 0x165, 0x17A
ALG_AES, ALG_SHA256, ALG_NULL, ALG_ECDSA, ALG_ECC, ALG_CFB = 0x0006, 0x000B, 0x0010, 0x0018, 0x0023, 0x0043
ECC_NIST_P256 = 0x0003
CAP_TPM_PROPERTIES = 6
PT_FAMILY_INDICATOR = 0x100

FIXED_TPM, FIXED_PARENT, SENSITIVE_DATA_ORIGIN, USER_WITH_AUTH = 0x2, 0x10, 0x20, 0x40
NO_DA, RESTRICTED, DECRYPT, SIGN = 0x400, 0x10000, 0x20000, 0x40000

# The identity key: generated inside the TPM, bound to it and to its parent, signing only.
KEY_ATTRIBUTES = FIXED_TPM | FIXED_PARENT | SENSITIVE_DATA_ORIGIN | USER_WITH_AUTH | NO_DA | SIGN
# Its parent: a storage key re-derived on demand from the TPM's owner hierarchy seed, so it
# is the same key every time on the same TPM and exists on no other.
PARENT_ATTRIBUTES = FIXED_TPM | FIXED_PARENT | SENSITIVE_DATA_ORIGIN | USER_WITH_AUTH | NO_DA | RESTRICTED | DECRYPT

MAX_RESPONSE = 8192
_RETRY = {0x908, 0x90A, 0x922}      # TPM_RC_YIELDED, TPM_RC_TESTING, TPM_RC_RETRY: ask again


class TpmError(Exception):
    """The TPM could not be reached, refused a command, or answered with something unexpected."""

    def __init__(self, message: str, rc=None):
        super().__init__(message)
        self.rc = rc


_RC_TEXT = {
    0x100: "TPM_RC_INITIALIZE: the TPM has not been started (start swtpm with --flags startup-clear)",
    0x101: "TPM_RC_FAILURE: the TPM is in failure mode",
    0x120: "TPM_RC_DISABLED: the TPM is disabled",
    0x902: "TPM_RC_OBJECT_MEMORY: the TPM has no free object slots (is a resource manager in use?)",
    0x921: "TPM_RC_LOCKOUT: the TPM is in dictionary-attack lockout",
    0x08E: "TPM_RC_AUTH_FAIL: wrong authorization value",
    0x0A2: "TPM_RC_BAD_AUTH: wrong authorization value",
    0x09F: "TPM_RC_INTEGRITY: this key blob was made by a different TPM, or under a different parent, or was altered",
    0x08B: "TPM_RC_HANDLE: no object at that handle (missing persistent parent?)",
    0x084: "TPM_RC_VALUE: the TPM rejected a value",
    0x0A6: "TPM_RC_CURVE: the TPM does not support NIST P-256",
}


def rc_text(rc: int) -> str:
    base = (0x80 | (rc & 0x3F)) if rc & 0x80 else rc       # format-one codes carry a parameter number
    return _RC_TEXT.get(base, f"TPM error 0x{rc:03x}")


# ------------------------------------------------------------------ marshaling
def _u16(v: int) -> bytes:
    return struct.pack(">H", v)


def _u32(v: int) -> bytes:
    return struct.pack(">I", v)


def _b2(data: bytes) -> bytes:
    return _u16(len(data)) + data


class _Reader:
    def __init__(self, data: bytes):
        self.d, self.i = data, 0

    def take(self, n: int) -> bytes:
        if self.i + n > len(self.d):
            raise TpmError("malformed TPM response (truncated)")
        out = self.d[self.i:self.i + n]
        self.i += n
        return out

    def u8(self) -> int:
        return self.take(1)[0]

    def u16(self) -> int:
        return struct.unpack(">H", self.take(2))[0]

    def u32(self) -> int:
        return struct.unpack(">I", self.take(4))[0]

    def b2(self) -> bytes:
        return self.take(self.u16())

    def rest(self) -> bytes:
        return self.take(len(self.d) - self.i)

    def end(self) -> None:
        if self.i != len(self.d):
            raise TpmError("malformed TPM response (trailing bytes)")


def _ecc_template(attributes: int, symmetric: bytes, scheme: bytes) -> bytes:
    """TPMT_PUBLIC for an ECC NIST P-256 key with nameAlg SHA-256 and no policy."""
    return (_u16(ALG_ECC) + _u16(ALG_SHA256) + _u32(attributes) + _b2(b"")
            + symmetric + scheme + _u16(ECC_NIST_P256) + _u16(ALG_NULL) + _b2(b"") + _b2(b""))


PARENT_TEMPLATE = _ecc_template(PARENT_ATTRIBUTES, _u16(ALG_AES) + _u16(128) + _u16(ALG_CFB), _u16(ALG_NULL))
KEY_TEMPLATE = _ecc_template(KEY_ATTRIBUTES, _u16(ALG_NULL), _u16(ALG_ECDSA) + _u16(ALG_SHA256))
_EMPTY_SENSITIVE = _b2(_b2(b"") + _b2(b""))      # TPM2B_SENSITIVE_CREATE: no auth value, no data


@dataclass
class EccPublic:
    attributes: int
    scheme: int
    scheme_hash: int
    curve: int
    x: bytes
    y: bytes

    def point(self) -> bytes:
        """The public key as an uncompressed SEC1 point (65 bytes)."""
        return b"\x04" + self.x.rjust(32, b"\0") + self.y.rjust(32, b"\0")


def parse_ecc_public(data: bytes) -> EccPublic:
    """Parse a TPMT_PUBLIC holding an ECC key."""
    r = _Reader(data)
    if r.u16() != ALG_ECC:
        raise TpmError("not an ECC key")
    r.u16()                                     # nameAlg
    attributes = r.u32()
    r.b2()                                      # authPolicy
    if r.u16() != ALG_NULL:                     # symmetric: algorithm, key bits, mode
        r.u16(), r.u16()
    scheme = r.u16()
    scheme_hash = r.u16() if scheme != ALG_NULL else ALG_NULL
    curve = r.u16()
    if r.u16() != ALG_NULL:                     # kdf
        r.u16()
    x, y = r.b2(), r.b2()
    r.end()
    return EccPublic(attributes, scheme, scheme_hash, curve, x, y)


def check_identity_key(pub: EccPublic) -> None:
    """Refuse any key that isn't a TPM-bound, signing-only ECDSA P-256 key."""
    if (pub.attributes & KEY_ATTRIBUTES != KEY_ATTRIBUTES or pub.attributes & (RESTRICTED | DECRYPT)
            or pub.scheme != ALG_ECDSA or pub.scheme_hash != ALG_SHA256 or pub.curve != ECC_NIST_P256
            or not 0 < len(pub.x) <= 32 or not 0 < len(pub.y) <= 32):
        raise TpmError("this is not a TPM-bound ECDSA P-256 signing key")


# ------------------------------------------------------------------ transports
def parse_tcti(tcti: str) -> tuple:
    """'device:/dev/tpmrm0' -> ('device', path); 'swtpm:host=H,port=P' -> ('tcp', H, P);
    'swtpm:path=P' -> ('unix', P)."""
    if tcti.startswith("/"):
        return ("device", tcti)
    name, _, conf = tcti.partition(":")
    if name == "device":
        return ("device", conf or "/dev/tpmrm0")
    if name == "swtpm":
        opts = {}
        for part in filter(None, conf.split(",")):
            k, sep, v = part.partition("=")
            if not sep or k not in ("host", "port", "path"):
                raise ValueError(f"bad swtpm option {part!r}: use host=, port= or path=")
            opts[k] = v
        if "path" in opts:
            return ("unix", opts["path"])
        return ("tcp", opts.get("host", "localhost"), int(opts.get("port", 2321)))
    raise ValueError(f"unknown TPM interface {tcti!r}: use device:/dev/tpmrm0 or swtpm:host=HOST,port=PORT")


def resolve_tcti(tcti=None, stored=None) -> str:
    """An explicit choice wins, then the HUM_TPM environment variable, then what a key file
    recorded, then the Linux default."""
    return tcti or os.environ.get("HUM_TPM") or stored or DEFAULT_TCTI


class _Link:
    def __init__(self, tcti: str, timeout: float):
        where = parse_tcti(tcti)
        self.fd = self.sock = None
        try:
            if where[0] == "device":
                self.fd = os.open(where[1], os.O_RDWR)
            elif where[0] == "tcp":
                self.sock = socket.create_connection(where[1:], timeout)
            else:
                self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                self.sock.settimeout(timeout)
                self.sock.connect(where[1])
        except OSError as e:
            if self.sock:
                self.sock.close()
            raise TpmError(f"cannot reach the TPM at {tcti}: {e.strerror or e}") from None

    def transact(self, cmd: bytes) -> bytes:
        try:
            if self.fd is not None:
                os.write(self.fd, cmd)
                return os.read(self.fd, MAX_RESPONSE)
            self.sock.sendall(cmd)
            head = self._recv(10)
            size = struct.unpack(">I", head[2:6])[0]
            if not 10 <= size <= MAX_RESPONSE:
                raise TpmError("malformed TPM response (bad size)")
            return head + self._recv(size - 10)
        except OSError as e:
            raise TpmError(f"lost the connection to the TPM: {e.strerror or e}") from None

    def _recv(self, n: int) -> bytes:
        out = b""
        while len(out) < n:
            chunk = self.sock.recv(n - len(out))
            if not chunk:
                raise TpmError("the TPM closed the connection")
            out += chunk
        return out

    def close(self) -> None:
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None
        if self.sock is not None:
            self.sock.close()
            self.sock = None


# ------------------------------------------------------------------ the client
def _persistent(parent: str) -> int:
    h = int(parent, 16)
    if not 0x81000000 <= h <= 0x81FFFFFF:
        raise ValueError(f"{parent} is not a persistent handle (0x81000000-0x81FFFFFF)")
    return h


class Tpm:
    """One open connection to a TPM. Use it with `with`: every transient object it loads is
    flushed from the TPM when it closes.

    `parent` is "owner" (Hum's storage key, re-created from the owner hierarchy each time; needs
    the owner authorization, which is empty on most devices) or a persistent storage key's
    handle such as "0x81000001" (no owner authorization needed)."""

    def __init__(self, tcti=None, timeout: float = 30.0):
        self.tcti = resolve_tcti(tcti)
        self._link = _Link(self.tcti, timeout)
        self._loaded: list = []

    def __enter__(self) -> "Tpm":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    def close(self) -> None:
        if self._link.fd is None and self._link.sock is None:
            return
        for handle in reversed(self._loaded):
            try:
                self.flush(handle)
            except TpmError:
                pass
        self._loaded.clear()
        self._link.close()

    def _call(self, cc: int, handles=(), params: bytes = b"", auth=None, out_handles: int = 0):
        body = b"".join(_u32(h) for h in handles)
        if auth is None:
            tag = ST_NO_SESSIONS
        else:
            # One password session per authorized handle. Attribute 0x01 = continueSession.
            sessions = b"".join(_u32(RS_PW) + _b2(b"") + b"\x01" + _b2(a) for a in auth)
            tag, body = ST_SESSIONS, body + _u32(len(sessions)) + sessions
        body += params
        cmd = _u16(tag) + _u32(10 + len(body)) + _u32(cc) + body
        for attempt in range(6):
            raw = self._link.transact(cmd)
            r = _Reader(raw)
            rtag, size, rc = r.u16(), r.u32(), r.u32()
            if size != len(raw):
                raise TpmError("malformed TPM response (size mismatch)")
            if rc in _RETRY and attempt < 5:
                time.sleep(0.05 * (attempt + 1))
                continue
            if rc:
                raise TpmError(rc_text(rc), rc)
            break
        out = [r.u32() for _ in range(out_handles)]
        if rtag == ST_SESSIONS:
            params_out = r.take(r.u32())       # what follows is the session area: nothing to check for passwords
        else:
            params_out = r.rest()
        return out, _Reader(params_out)

    def flush(self, handle: int) -> None:
        self._call(CC_FLUSH_CONTEXT, params=_u32(handle))

    def _parent(self, parent: str, owner_auth: bytes) -> int:
        if parent != "owner":
            return _persistent(parent)
        (handle,), _ = self._call(CC_CREATE_PRIMARY, [RH_OWNER],
                                  _EMPTY_SENSITIVE + _b2(PARENT_TEMPLATE) + _b2(b"") + _u32(0),
                                  auth=[owner_auth], out_handles=1)
        self._loaded.append(handle)
        return handle

    def create_identity_key(self, parent: str = "owner", owner_auth: bytes = b"") -> tuple:
        """Create a new ECDSA P-256 signing key inside the TPM. Returns (public, private): the
        TPMT_PUBLIC and the TPM-encrypted private blob, both safe to store on disk."""
        ph = self._parent(parent, owner_auth)
        _, r = self._call(CC_CREATE, [ph], _EMPTY_SENSITIVE + _b2(KEY_TEMPLATE) + _b2(b"") + _u32(0), auth=[b""])
        private, public = r.b2(), r.b2()
        check_identity_key(parse_ecc_public(public))
        return public, private

    def load(self, public: bytes, private: bytes, parent: str = "owner", owner_auth: bytes = b"") -> int:
        ph = self._parent(parent, owner_auth)
        (handle,), _ = self._call(CC_LOAD, [ph], _b2(private) + _b2(public), auth=[b""], out_handles=1)
        self._loaded.append(handle)
        return handle

    def sign(self, handle: int, digest: bytes) -> tuple:
        """ECDSA-sign a SHA-256 digest. Returns (r, s)."""
        if len(digest) != 32:
            raise ValueError("expected a SHA-256 digest")
        validation = _u16(ST_HASHCHECK) + _u32(RH_NULL) + _b2(b"")    # no ticket: the key is unrestricted
        _, r = self._call(CC_SIGN, [handle], _b2(digest) + _u16(ALG_ECDSA) + _u16(ALG_SHA256) + validation,
                          auth=[b""])
        if r.u16() != ALG_ECDSA or r.u16() != ALG_SHA256:
            raise TpmError("the TPM returned an unexpected kind of signature")
        sig_r, sig_s = r.b2(), r.b2()
        r.end()
        return int.from_bytes(sig_r, "big"), int.from_bytes(sig_s, "big")

    def describe(self) -> dict:
        """Family, revision, manufacturer and firmware version (TPM_PT_FAMILY_INDICATOR...)."""
        _, r = self._call(CC_GET_CAPABILITY, params=_u32(CAP_TPM_PROPERTIES) + _u32(PT_FAMILY_INDICATOR) + _u32(13))
        r.u8()                                                  # moreData
        if r.u32() != CAP_TPM_PROPERTIES:
            raise TpmError("malformed TPM response (capability)")
        props = {}
        for _ in range(r.u32()):
            k = r.u32()
            props[k] = r.u32()

        def text(*keys):
            raw = b"".join(props.get(k, 0).to_bytes(4, "big") for k in keys).replace(b"\0", b" ")
            return " ".join(raw.decode("ascii", "replace").split())

        fw1, fw2 = props.get(0x10B, 0), props.get(0x10C, 0)
        return {"interface": self.tcti, "family": text(0x100), "revision": props.get(0x102, 0) / 100,
                "manufacturer": text(0x105), "vendor": text(0x106, 0x107, 0x108, 0x109),
                "firmware": f"{fw1 >> 16}.{fw1 & 0xFFFF}.{fw2 >> 16}.{fw2 & 0xFFFF}"}
