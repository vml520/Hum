"""Hum over TCP (asyncio): length-prefixed frames carrying the handshake, then encrypted records.

    serve(target, handler)   run a Target; handler(device_id, data) -> reply bytes or None
    enroll(device, token)    enroll once (the first handshake)
    connect(device)          open a session and return an encrypted Channel
"""
from __future__ import annotations

import asyncio
from typing import Awaitable, Callable, Optional

from .session import Session
from .source import Device
from .target import Target
from .wire import MAX_BLOB, ProtocolError

MAX_FRAME = MAX_BLOB + 64
HANDSHAKE_TIMEOUT = 15.0
IDLE_TIMEOUT = 300.0
_DATA, _CLOSE = b"\x00", b"\x01"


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

    def __init__(self, reader, writer, session: Session):
        self.reader, self.writer, self.session = reader, writer, session

    @property
    def device_id(self) -> str:
        return self.session.device_id.hex()

    @property
    def winding_count(self) -> int:
        return self.session.k

    async def send(self, data: bytes) -> None:
        await write_frame(self.writer, self.session.seal(_DATA + bytes(data)))

    async def recv(self, timeout: float = IDLE_TIMEOUT) -> Optional[bytes]:
        """The next message, or None when the other side closes."""
        try:
            pt = self.session.open(await read_frame(self.reader, timeout))
        except asyncio.IncompleteReadError:
            return None
        if pt[:1] == _CLOSE:
            return None
        if pt[:1] != _DATA:
            raise ProtocolError("unknown record type")
        return pt[1:]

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
                msg = await channel.recv()
                if msg is None:
                    break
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
    return Channel(reader, writer, session)


async def enroll(device: Device, token_info: dict, address: Optional[str] = None) -> Channel:
    """Enrollment: register this device with its Target. Returns the first session."""
    return await _handshake(device, device.enroll_handshake(token_info), address)


async def connect(device: Device, address: Optional[str] = None) -> Channel:
    """Session: prove this device and open an encrypted session."""
    return await _handshake(device, device.session_handshake(), address)
