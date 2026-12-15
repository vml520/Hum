"""Tunnels: TCP protocols (MQTT, HTTP, Modbus/TCP ...) carried over Hum, the way stunnel carries
them over TLS (SPEC §5.14).

    app --TCP--> Tunnel (device) ==== one Hum session per connection ====> forwarder (Target) --TCP--> service

The first record of each session names the service, which the device must have been granted;
half-closes are carried both ways.
"""
from __future__ import annotations

import asyncio
import ipaddress
import logging
import socket
import time
from typing import Dict, Optional, Tuple

from .ledger import EVERY_SERVICE
from .net import _CLOSE, _DATA, _EOF, _OPEN, Channel, connect, serve_channels, split_address
from .source import Device, DeviceBusy
from .target import Target
from .wire import ProtocolError

log = logging.getLogger("hum.tunnel")

CHUNK = 16384                 # bytes read from TCP per record
TUNNEL_IDLE_TIMEOUT = 600.0   # no traffic either way for this long: the connection is closed
CLOSE_TIMEOUT = 30.0          # once one direction has ended, how long the other may stay silent
CONNECT_TIMEOUT = 10.0
BUSY_RETRY = 10.0             # how long to wait for another process's handshake on this device
SIGN_OFF_GRACE = 0.5          # how long a new connection waits for ending ones to sign off first
_NET_ERRORS = (ConnectionError, OSError, ProtocolError, asyncio.IncompleteReadError, asyncio.TimeoutError)

PROXY_V2_SIGNATURE = b"\r\n\r\n\x00\r\nQUIT\n"
PP2_TYPE_UNIQUE_ID = 0x05


def _no_delay(writer) -> None:
    sock = writer.get_extra_info("socket")
    if sock is not None and sock.family in (socket.AF_INET, socket.AF_INET6):
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)


async def _close_stream(writer) -> None:
    writer.close()
    try:
        await writer.wait_closed()
    except (ConnectionError, OSError):
        pass


# ------------------------------------------------------------------ both directions at once
class _Splice:
    """Moves bytes between a TCP connection and a Hum channel, in both directions, until both
    have ended (half-closes are carried) or either side closes or fails."""

    def __init__(self, reader, writer, channel: Channel, on_ending=None):
        self.reader, self.writer, self.channel = reader, writer, channel
        self.on_ending = on_ending             # called once, when the first direction ends
        self.last = time.monotonic()
        self.sent = self.received = 0          # bytes TCP -> Hum, Hum -> TCP

    async def _up(self) -> str:
        while True:
            try:
                data = await self.reader.read(CHUNK)
            except (ConnectionError, OSError):
                return "error"
            self.last = time.monotonic()
            try:
                if not data:
                    await self.channel.send_eof()
                    return "eof"
                await self.channel.send(data)
            except _NET_ERRORS:
                return "error"
            self.sent += len(data)

    async def _down(self) -> str:
        while True:
            try:
                kind, body = await self.channel._next(None)
            except _NET_ERRORS:
                return "error"
            self.last = time.monotonic()
            if kind == _EOF:
                try:
                    if self.writer.can_write_eof():
                        self.writer.write_eof()
                except (ConnectionError, OSError):
                    pass
                return "eof"
            if kind != _DATA:
                return "closed"                # the other end closed or signed off
            try:
                self.writer.write(body)
                await self.writer.drain()
            except (ConnectionError, OSError):
                return "error"
            self.received += len(body)

    async def run(self, idle_timeout: Optional[float], close_timeout: float) -> bool:
        """True if both directions ended cleanly (each with an end-of-data)."""
        pending = {asyncio.ensure_future(self._up()), asyncio.ensure_future(self._down())}
        limit = idle_timeout or None
        try:
            while pending:
                wait = None if limit is None else max(0.05, limit - (time.monotonic() - self.last))
                done, pending = await asyncio.wait(pending, timeout=wait, return_when=asyncio.FIRST_COMPLETED)
                if any(t.result() != "eof" for t in done):
                    return False
                if done:
                    limit = close_timeout      # one direction is finished; the other may not go quiet
                    if self.on_ending:
                        self.on_ending()
                        self.on_ending = None
                elif limit is not None and time.monotonic() - self.last >= limit:
                    return False
            return True
        finally:
            for t in pending:
                t.cancel()
            await asyncio.gather(*pending, return_exceptions=True)


# ------------------------------------------------------------------ Target side
def parse_forwards(specs) -> Dict[str, Tuple[str, int]]:
    """["mqtt=127.0.0.1:1883", "127.0.0.1:8080"] -> {"mqtt": (...), "": (...)}; "" is the default."""
    out = {}
    for spec in specs:
        name, eq, addr = spec.rpartition("=")
        name = name if eq else ""
        if name == EVERY_SERVICE:
            raise ValueError(f"{EVERY_SERVICE} means every service in a grant; it can't name one")
        if name in out:
            raise ValueError(f"service {name or '(default)'} is forwarded twice")
        host, port = split_address(addr, 0)
        if not port:
            raise ValueError(f"no port in {spec!r}")
        out[name] = (host, port)
    if not out:
        raise ValueError("nothing to forward to")
    return out


def proxy_v2_header(channel: Channel) -> bytes:
    """A PROXY protocol v2 header: both ends' addresses, and the device ID in the unique-ID field."""
    tlv = bytes([PP2_TYPE_UNIQUE_ID]) + len(channel.device_id).to_bytes(2, "big") + channel.device_id.encode()
    src, dst = channel.writer.get_extra_info("peername"), channel.writer.get_extra_info("sockname")
    try:
        s, d = ipaddress.ip_address(src[0]), ipaddress.ip_address(dst[0])
        if s.version != d.version:
            raise ValueError
        fam = 0x11 if s.version == 4 else 0x21                       # TCP over IPv4 / IPv6
        addrs = s.packed + d.packed + int(src[1]).to_bytes(2, "big") + int(dst[1]).to_bytes(2, "big")
    except (TypeError, ValueError, IndexError):
        fam, addrs = 0x00, b""                                       # unknown addresses
    body = addrs + tlv
    return PROXY_V2_SIGNATURE + bytes([0x21, fam]) + len(body).to_bytes(2, "big") + body


def forwarder(forwards: Dict[str, Tuple[str, int]], *, proxy_protocol: bool = False,
              idle_timeout: Optional[float] = TUNNEL_IDLE_TIMEOUT, close_timeout: float = CLOSE_TIMEOUT):
    """The Target's side, for serve_channels(): connects each session to the service it names, if
    the device may use it."""
    async def on_channel(channel: Channel) -> None:
        dev = channel.device_id[:12] + "…"
        kind, body = await channel._next(close_timeout)
        if kind in (None, _CLOSE):
            return                                                   # e.g. an enrollment, then goodbye
        if kind != _OPEN:
            log.warning("%s  not a tunnel session; closed", dev)
            return
        name = body.decode("utf-8", "replace")
        if name not in forwards:
            log.warning("%s  asked for unknown service %r; closed", dev, name)
            return
        if not channel.target.authorize(channel.device_id, name):
            log.warning("%s  may not use service %r; closed", dev, name)
            return
        host, port = forwards[name]
        label = f"{name + ' ' if name else ''}{host}:{port}"
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_connection(host, port), CONNECT_TIMEOUT)
        except (OSError, asyncio.TimeoutError) as e:
            log.warning("%s  could not reach %s (%s); closed", dev, label, e.__class__.__name__)
            return
        _no_delay(writer)
        splice = _Splice(reader, writer, channel)
        try:
            if proxy_protocol:
                writer.write(proxy_v2_header(channel))
            log.info("%s  tunnel to %s opened (winding %d%s)", dev, label, channel.winding_count,
                     ", resumed" if channel.resumed else "")
            if await splice.run(idle_timeout, close_timeout):
                try:
                    await channel._next(close_timeout)               # the device signs off or closes
                except _NET_ERRORS:
                    pass
        finally:
            await _close_stream(writer)
            log.info("%s  tunnel to %s closed (%d bytes in, %d out)", dev, label, splice.sent, splice.received)

    return on_channel


async def serve_tunnels(target: Target, forwards, host: str = "127.0.0.1", port: int = 7300, **options):
    """Run a Target that forwards tunnel sessions to TCP services (see forwarder())."""
    if not isinstance(forwards, dict):
        forwards = parse_forwards(forwards)
    return await serve_channels(target, forwarder(forwards, **options), host, port)


# ------------------------------------------------------------------ device side
class Tunnel:
    """The device's side: carries each local TCP connection over its own Hum session. It runs
    one handshake at a time and keeps Checkpoint Tokens, so later connections resume."""

    def __init__(self, device: Device, address: Optional[str] = None, *,
                 idle_timeout: Optional[float] = TUNNEL_IDLE_TIMEOUT, close_timeout: float = CLOSE_TIMEOUT):
        self.device, self.address = device, address
        self.idle_timeout, self.close_timeout = idle_timeout, close_timeout
        self._lock = asyncio.Lock()             # one handshake or sign-off at a time
        self._ending = set()                    # connections on their way to signing off
        self._settled = asyncio.Event()
        self._settled.set()
        self.servers = []

    async def listen(self, host: str = "127.0.0.1", port: int = 0, service: str = "") -> int:
        """Accept local connections on host:port for the named service; returns the port."""
        if len(service.encode()) > 255:
            raise ValueError("service names are at most 255 bytes")
        server = await asyncio.start_server(lambda r, w: self._on_local(r, w, service), host, port)
        self.servers.append(server)
        return server.sockets[0].getsockname()[1]

    def _mark_ending(self, key) -> None:
        self._ending.add(key)
        self._settled.clear()

    def _mark_ended(self, key) -> None:
        self._ending.discard(key)
        if not self._ending:
            self._settled.set()

    async def _connect(self) -> Channel:
        # Let an ending connection sign off first, so this one can resume from its token.
        if self._ending:
            try:
                await asyncio.wait_for(self._settled.wait(), SIGN_OFF_GRACE)
            except asyncio.TimeoutError:
                pass
        deadline = time.monotonic() + BUSY_RETRY
        delay = 0.02
        async with self._lock:
            while True:
                try:
                    return await connect(self.device, self.address)
                except DeviceBusy:                  # another process is in a handshake on this device
                    if time.monotonic() > deadline:
                        raise
                    await asyncio.sleep(delay)
                    delay = min(delay * 2, 0.5)

    async def _on_local(self, reader, writer, service: str) -> None:
        label = service or "(default)"
        try:
            channel = await self._connect()
        except Exception as e:                      # refused, unreachable, quarantined ...
            log.warning("connection for %s refused: %s", label, e)
            await _close_stream(writer)
            return
        _no_delay(writer)
        key = object()
        splice = _Splice(reader, writer, channel, on_ending=lambda: self._mark_ending(key))
        clean = False
        try:
            await channel._control(_OPEN, service.encode())
            log.info("tunnel to %s opened (winding %d%s)", label, channel.winding_count,
                     ", resumed" if channel.resumed else "")
            clean = await splice.run(self.idle_timeout, self.close_timeout)
        except _NET_ERRORS:
            pass
        finally:
            await _close_stream(writer)
            try:
                if clean:
                    async with self._lock:                         # so the next connection resumes
                        await channel.sign_off(self.close_timeout)
                else:
                    await channel.close()
            except _NET_ERRORS:
                pass
            finally:
                self._mark_ended(key)
            log.info("tunnel to %s closed (%d bytes out, %d in)", label, splice.sent, splice.received)

    async def close(self) -> None:
        for server in self.servers:
            server.close()
            await server.wait_closed()

    async def serve_forever(self) -> None:
        await asyncio.gather(*(s.serve_forever() for s in self.servers))


def parse_listens(specs) -> list:
    """["127.0.0.1:1883=mqtt", "8080"] -> [("127.0.0.1", 1883, "mqtt"), ("127.0.0.1", 8080, "")]."""
    out = []
    for spec in specs:
        addr, eq, name = spec.partition("=")
        host, port = split_address(addr if ":" in addr else f"127.0.0.1:{addr}", 0)
        if not port:
            raise ValueError(f"no port in {spec!r}")
        out.append((host, port, name))
    return out


__all__ = ["Tunnel", "forwarder", "serve_tunnels", "parse_forwards", "parse_listens", "proxy_v2_header",
           "TUNNEL_IDLE_TIMEOUT", "CLOSE_TIMEOUT"]
