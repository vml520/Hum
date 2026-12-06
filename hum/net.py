"""Hum over TCP (asyncio): length-prefixed frames carrying the handshake, then encrypted records.

    serve(target, handler)   run a Target; handler(device_id, data) -> reply bytes or None
    enroll(device, token)    enroll once (the first handshake)
    connect(device)          open a session and return an encrypted Channel; resumes from a
                             Checkpoint Token when the device holds one
    channel.sign_off()       end a session gracefully and receive a Checkpoint Token

Inside the encrypted channel each record starts with one type byte: data, close, sign-off
request (device to Target) or checkpoint (Target to device).
"""
from __future__ import annotations

import asyncio
import time
from typing import Awaitable, Callable, Optional

from .session import Session
from .source import Device, DeviceBusy, ResumeDeclined
from .target import Target
from .wire import MAX_BLOB, ProtocolError

MAX_FRAME = MAX_BLOB + 64
HANDSHAKE_TIMEOUT = 15.0
IDLE_TIMEOUT = 300.0
_DATA, _CLOSE, _SIGN_OFF, _CHECKPOINT = b"\x00", b"\x01", b"\x02", b"\x03"


async def read_frame(reader: asyncio.StreamReader, timeout: float) -> bytes:
    n = int.from_bytes(await asyncio.wait_for(reader.readexactly(4), timeout), "big")
    if n > MAX_FRAME:
        raise ProtocolError("frame too large")
    return await asyncio.wait_for(reader.readexactly(n), timeout)


async def write_frame(writer: asyncio.StreamWriter, data: bytes) -> None:
    writer.write(len(data).to_bytes(4, "big") + data)
    await writer.drain()


def split_address(address: str, default_port: int = 7300) -> tuple:
    host, _, port = address.rpartition(":")
    return (host or address, int(port)) if port.isdigit() else (address, default_port)


class Channel:
    """An open, authenticated, encrypted connection."""

    def __init__(self, reader, writer, session: Session, device: Optional[Device] = None):
        self.reader, self.writer, self.session, self.device = reader, writer, session, device

    @property
    def device_id(self) -> str:
        return self.session.device_id.hex()

    @property
    def winding_count(self) -> int:
        return self.session.k

    @property
    def resumed(self) -> bool:
        """Whether this session was resumed from a Checkpoint Token."""
        return self.session.resumed

    async def send(self, data: bytes) -> None:
        await write_frame(self.writer, self.session.seal(_DATA + bytes(data)))

    async def _record(self, timeout: float) -> tuple:
        """(type, body) of the next record; (None, b"") when the connection ends."""
        try:
            pt = self.session.open(await read_frame(self.reader, timeout))
        except asyncio.IncompleteReadError:
            return None, b""
        if not pt or pt[:1] not in (_DATA, _CLOSE, _SIGN_OFF, _CHECKPOINT):
            raise ProtocolError("unknown record type")
        return pt[:1], pt[1:]

    async def recv(self, timeout: float = IDLE_TIMEOUT) -> Optional[bytes]:
        """The next message, or None when the other side closes."""
        kind, body = await self._record(timeout)
        if kind is None or kind == _CLOSE:
            return None
        if kind != _DATA:
            raise ProtocolError("unexpected control record")
        return body

    async def sign_off(self, timeout: float = HANDSHAKE_TIMEOUT) -> bool:
        """Device side: end the session gracefully, asking the Target for a Checkpoint Token
        so the next connect() can resume without the device signing. Read any replies you want
        before calling this: data still arriving is discarded. Returns whether a token was
        received (the Target issues none if this session has been overtaken by another)."""
        if self.device is None:
            raise RuntimeError("only the device side of a channel signs off")
        await write_frame(self.writer, self.session.seal(_SIGN_OFF))
        got = False
        try:
            while True:
                kind, body = await self._record(timeout)
                if kind is None or kind == _CLOSE:
                    break
                if kind == _CHECKPOINT:
                    try:
                        self.device.accept_checkpoint(self.session, body)
                        got = True
                    except DeviceBusy:
                        pass                    # another handshake is under way: it supersedes this token
                elif kind != _DATA:
                    raise ProtocolError("unexpected control record")
        finally:
            await self.close()
        return got

    async def close(self) -> None:
        try:
            if not self.session.closed and not self.writer.is_closing():
                await write_frame(self.writer, self.session.seal(_CLOSE))
        except (ConnectionError, ProtocolError):
            pass
        self.writer.close()
        try:
            await self.writer.wait_closed()
        except (ConnectionError, OSError):
            pass


Handler = Callable[[str, bytes], Awaitable[Optional[bytes]]]


async def serve(target: Target, handler: Handler, host: str = "127.0.0.1", port: int = 7300):
    async def on_connection(reader, writer):
        peer = writer.get_extra_info("peername")
        hs = target.handshake(peer[0] if peer else "")
        channel = None
        try:
            reply, _ = hs.receive(await read_frame(reader, HANDSHAKE_TIMEOUT))
            await write_frame(writer, reply)
            if hs.done:
                return
            reply, session = hs.receive(await read_frame(reader, HANDSHAKE_TIMEOUT))
            await write_frame(writer, reply)
            if session is None:
                return
            channel = Channel(reader, writer, session)
            while True:
                kind, msg = await channel._record(IDLE_TIMEOUT)
                if kind is None or kind == _CLOSE:
                    break
                if kind == _SIGN_OFF:
                    checkpoint = target.checkpoint(session)
                    if checkpoint is not None:
                        await write_frame(writer, session.seal(_CHECKPOINT + checkpoint))
                    break
                if kind != _DATA:
                    raise ProtocolError("unexpected control record")
                answer = await handler(channel.device_id, msg)
                if answer is not None:
                    await channel.send(answer)
        except (ProtocolError, asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError):
            pass
        finally:
            if channel:
                await channel.close()
            else:
                writer.close()

    return await asyncio.start_server(on_connection, host, port)


async def _handshake(device: Device, hs, address: Optional[str]) -> Channel:
    host, port = split_address(address or device.state["target"]["address"])
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), HANDSHAKE_TIMEOUT)
    except BaseException:
        hs.abort()
        raise
    try:
        await write_frame(writer, hs.hello())
        await write_frame(writer, hs.on_challenge(await read_frame(reader, HANDSHAKE_TIMEOUT)))
        session = hs.on_ack(await read_frame(reader, HANDSHAKE_TIMEOUT))
    except BaseException:
        hs.abort()
        writer.close()
        raise
    return Channel(reader, writer, session, device)


async def enroll(device: Device, token_info: dict, address: Optional[str] = None, replaces=None) -> Channel:
    """Enrollment: register this device with its Target. Returns the first session.
    replaces: the Device (or anchor) of the identity this one succeeds, e.g. under a previous
    owner; its key signs once to link the two. Retire it afterwards."""
    return await _handshake(device, device.enroll_handshake(token_info, replaces), address)


async def connect(device: Device, address: Optional[str] = None, resume: bool = True) -> Channel:
    """Session: prove this device and open an encrypted session. If the device holds a
    Checkpoint Token from Sign-off (and resume is True), resume from it first; if the Target
    declines it, fall back to a full session on a new connection."""
    cp = device.checkpoint
    if resume and cp and cp["expires"] > time.time():
        try:
            return await _handshake(device, device.resume_handshake(), address)
        except ResumeDeclined:
            pass
    return await _handshake(device, device.session_handshake(), address)
