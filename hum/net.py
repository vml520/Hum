"""Hum over TCP (asyncio): length-prefixed frames carrying the handshake, then encrypted records,
each starting with a record type byte (SPEC §5.4).

    serve(target, handler)              a Target with a message service
    serve_channels(target, on_channel)  a Target that hands each session to on_channel
    enroll(device, token)               the first handshake
    connect(device)                     a session, resumed when the device holds a Checkpoint Token
"""
from __future__ import annotations

import asyncio
import time
from typing import Awaitable, Callable, Optional, Union

from .session import Session
from .source import Device, DeviceBusy, ResumeDeclined
from .target import Target
from .wire import MAX_BLOB, ProtocolError

MAX_FRAME = MAX_BLOB + 64
HANDSHAKE_TIMEOUT = 15.0
IDLE_TIMEOUT = 300.0
_DATA, _CLOSE, _SIGN_OFF, _CHECKPOINT, _EOF, _OPEN = b"\x00", b"\x01", b"\x02", b"\x03", b"\x04", b"\x05"
_RECORD_TYPES = (_DATA, _CLOSE, _SIGN_OFF, _CHECKPOINT, _EOF, _OPEN)


async def read_frame(reader: asyncio.StreamReader, timeout: float) -> bytes:
    n = int.from_bytes(await asyncio.wait_for(reader.readexactly(4), timeout), "big")
    if n > MAX_FRAME:
        raise ProtocolError("frame too large")
    return await asyncio.wait_for(reader.readexactly(n), timeout)


async def write_frame(writer: asyncio.StreamWriter, data: bytes) -> None:
    writer.write(len(data).to_bytes(4, "big") + data)
    await writer.drain()


def split_address(address: str, default_port: int = 7300) -> tuple:
    """Split "host:port", "[v6addr]:port" or "host" into (host, port)."""
    host, _, port = address.rpartition(":")
    if not port.isdigit() or (host.startswith("[") != host.endswith("]")) or (":" in host and not host.startswith("[")):
        host, port = address, str(default_port)
    return host.strip("[]") or address, int(port)


class Channel:
    """An open, authenticated, encrypted connection."""

    def __init__(self, reader, writer, session: Session, device: Optional[Device] = None,
                 target: Optional[Target] = None):
        self.reader, self.writer, self.session = reader, writer, session
        self.device, self.target = device, target         # whichever end this is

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

    def export(self, label: Union[str, bytes], context: bytes = b"", length: int = 32) -> bytes:
        """Keying material for the application (see Session.export)."""
        return self.session.export(label, context, length)

    async def send(self, data: bytes) -> None:
        await self._control(_DATA, bytes(data))

    async def send_eof(self) -> None:
        """Half-close: this side will send no more data; the other direction stays open."""
        await self._control(_EOF)

    async def _control(self, kind: bytes, body: bytes = b"") -> None:
        await write_frame(self.writer, self.session.seal(kind + body))

    async def _record(self, timeout: Optional[float]) -> tuple:
        """(type, body) of the next record; (None, b"") when the connection ends."""
        try:
            pt = self.session.open(await read_frame(self.reader, timeout))
        except asyncio.IncompleteReadError:
            return None, b""
        if not pt or pt[:1] not in _RECORD_TYPES:
            raise ProtocolError("unknown record type")
        return pt[:1], pt[1:]

    async def _next(self, timeout: Optional[float]) -> tuple:
        """The next record. On the Target side a sign-off request is answered here, with a
        Checkpoint Token, and reported as the end of the session (_CLOSE)."""
        kind, body = await self._record(timeout)
        if kind == _SIGN_OFF and self.target is not None:
            checkpoint = self.target.checkpoint(self.session)
            if checkpoint is not None:
                await self._control(_CHECKPOINT, checkpoint)
            return _CLOSE, b""
        return kind, body

    async def recv(self, timeout: Optional[float] = IDLE_TIMEOUT) -> Optional[bytes]:
        """The next message, or None once the other side has finished sending (it closed,
        signed off, or half-closed with send_eof())."""
        kind, body = await self._next(timeout)
        if kind is None or kind in (_CLOSE, _EOF):
            return None
        if kind != _DATA:
            raise ProtocolError("unexpected control record")
        return body

    async def sign_off(self, timeout: float = HANDSHAKE_TIMEOUT) -> bool:
        """Device side: end the session and ask for a Checkpoint Token, so the next connect()
        resumes without signing. Data still arriving is discarded. Returns whether a token came."""
        if self.device is None:
            raise RuntimeError("only the device side of a channel signs off")
        await self._control(_SIGN_OFF)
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
                elif kind not in (_DATA, _EOF):
                    raise ProtocolError("unexpected control record")
        finally:
            await self.close()
        return got

    async def close(self) -> None:
        try:
            if not self.session.closed and not self.writer.is_closing():
                await self._control(_CLOSE)
        except (ConnectionError, ProtocolError):
            pass
        self.writer.close()
        try:
            await self.writer.wait_closed()
        except (ConnectionError, OSError):
            pass


Handler = Callable[[str, bytes], Awaitable[Optional[bytes]]]
ChannelHandler = Callable[[Channel], Awaitable[None]]


async def serve_channels(target: Target, on_channel: ChannelHandler, host: str = "127.0.0.1", port: int = 7300):
    """Run a Target that hands each authenticated session to on_channel(channel) and closes it
    when that returns. Sign-off requests are answered inside channel.recv()."""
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
            channel = Channel(reader, writer, session, target=target)
            await on_channel(channel)
        except (ProtocolError, asyncio.IncompleteReadError, asyncio.TimeoutError, ConnectionError):
            pass
        finally:
            if channel:
                await channel.close()
            else:
                writer.close()

    return await asyncio.start_server(on_connection, host, port)


async def serve(target: Target, handler: Handler, host: str = "127.0.0.1", port: int = 7300):
    """Run a Target with a message service: handler(device_id, data) returns the reply, or None."""
    async def on_channel(channel: Channel):
        while True:
            msg = await channel.recv(IDLE_TIMEOUT)
            if msg is None:
                return
            answer = await handler(channel.device_id, msg)
            if answer is not None:
                await channel.send(answer)

    return await serve_channels(target, on_channel, host, port)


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
    """Enroll this device with its Target; returns the first session. `replaces`: see
    Device.enroll_handshake."""
    return await _handshake(device, device.enroll_handshake(token_info, replaces), address)


async def connect(device: Device, address: Optional[str] = None, resume: bool = True) -> Channel:
    """Open a session. With a Checkpoint Token (and resume=True) it resumes, falling back to a
    full session if the Target declines the token."""
    cp = device.checkpoint
    if resume and cp and cp["expires"] > time.time():
        try:
            return await _handshake(device, device.resume_handshake(), address)
        except ResumeDeclined:
            pass
    return await _handshake(device, device.session_handshake(), address)
