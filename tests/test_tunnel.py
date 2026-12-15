"""Tunnels (any TCP protocol carried over Hum) and exporters (keying material for applications)."""
import asyncio
import hashlib
import http.server
import ipaddress
import os
import shutil
import socket
import socketserver
import subprocess
import sys
import threading
import time
import urllib.request
from pathlib import Path

import pytest

from conftest import run
from hum import Device, Target, Tunnel, connect, enroll, serve_channels, serve_tunnels
from hum.ledger import EVERY_SERVICE
from hum.session import MAX_EXPORT
from hum.source import parse_bundle
from hum.tunnel import PROXY_V2_SIGNATURE, parse_forwards, parse_listens
from test_transfer import enroll_successor

ROOT = Path(__file__).resolve().parents[1]


# ------------------------------------------------------------------ exporters
def test_exports_match_at_both_ends_and_nowhere_else(world):
    dev = world.new_device()
    a_dev, a_tgt = world.session(dev)
    b_dev, b_tgt = world.session(dev)
    key = a_dev.export("myapp mqtt psk")
    assert key == a_tgt.export("myapp mqtt psk") == a_tgt.export(b"myapp mqtt psk") and len(key) == 32
    assert key != b_dev.export("myapp mqtt psk") == b_tgt.export("myapp mqtt psk")     # each session its own
    outputs = {key, a_dev.export("myapp other"), a_dev.export("myapp mqtt psk", b"context"),
               a_dev.export("myapp mqtt psk", b"context2"), a_dev.export("myapp mqtt psk", length=64)[:32]}
    assert len(outputs) == 5                    # labels, contexts and lengths all give independent keys
    assert len(a_dev.export("x", length=MAX_EXPORT)) == MAX_EXPORT
    for bad in ({"label": ""}, {"label": "x" * 256}, {"label": "x", "length": 0},
                {"label": "x", "length": MAX_EXPORT + 1}):
        with pytest.raises(ValueError):
            a_dev.export(**bad)


def test_resumed_sessions_export_too(world):
    dev = world.new_device()
    first = world.session(dev)
    world.sign_off(dev, first)
    r_dev, r_tgt = world.resume(dev)
    assert r_dev.resumed and r_dev.export("label") == r_tgt.export("label") != first[0].export("label")


def test_exports_over_tcp(tmp_path):
    async def main():
        t = Target.init(tmp_path / "t")
        seen = []

        async def on_channel(channel):
            seen.append(channel.export("app key", b"ctx"))
            await channel.recv()
        server = await serve_channels(t, on_channel, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        dev, token = Device.create(tmp_path / "d", t.issue_token(1, 1, "x", f"127.0.0.1:{port}"))
        ch = await enroll(dev, token)
        mine = ch.export("app key", b"ctx")
        await ch.close()
        await asyncio.sleep(0.1)
        server.close()
        return mine, seen
    mine, seen = asyncio.run(main())
    assert seen == [mine]


# ------------------------------------------------------------------ tunnel fixtures
class Rig:
    """A Target forwarding to TCP services, an enrolled device, and the device's tunnel."""

    def __init__(self, tmp_path):
        self.tmp = tmp_path
        self.closers = []

    async def start(self, forwards, *, anchor="software", tpm=None, services=(EVERY_SERVICE,), **options):
        self.target = Target.init(self.tmp / "target")
        server = await serve_tunnels(self.target, forwards, "127.0.0.1", 0, **options)
        self.closers.append(server)
        self.port = server.sockets[0].getsockname()[1]
        bundle = self.target.issue_token(2 if anchor == "tpm" else 1, 1, "unit", f"127.0.0.1:{self.port}",
                                         services=services)
        self.device, token = Device.create(self.tmp / "device", bundle, anchor=anchor, tpm=tpm)
        await (await enroll(self.device, token)).close()
        self.tunnel = Tunnel(self.device, idle_timeout=options.get("idle_timeout", 600),
                             close_timeout=options.get("close_timeout", 30))
        return self

    async def listen(self, service=""):
        return await self.tunnel.listen("127.0.0.1", 0, service)

    async def stop(self):
        await self.tunnel.close()
        for s in self.closers:
            s.close()

    def kinds(self):
        return [e["kind"] for e in self.target.ledger.events(self.device.id, 1000)]


async def backend(handler):
    server = await asyncio.start_server(handler, "127.0.0.1", 0)
    return server, f"127.0.0.1:{server.sockets[0].getsockname()[1]}"


async def digest_service(reader, writer):
    """Reads until the client half-closes, then answers with the SHA-256 of everything."""
    data = await reader.read()
    writer.write(hashlib.sha256(data).digest())
    await writer.drain()
    writer.close()


async def exchange(port, payload, read_timeout=30):
    reader, writer = await asyncio.open_connection("127.0.0.1", port)
    writer.write(payload)
    await writer.drain()
    writer.write_eof()
    got = await asyncio.wait_for(reader.read(), read_timeout)
    writer.close()
    return got


# ------------------------------------------------------------------ tunnels
def test_large_transfers_with_half_close_and_resumption(tmp_path):
    async def main():
        svc, addr = await backend(digest_service)
        rig = await Rig(tmp_path).start([addr])
        port = await rig.listen()
        for size in (0, 1, 16383, 16384, 16385, 5_000_000):
            payload = os.urandom(size)
            assert await exchange(port, payload) == hashlib.sha256(payload).digest()
        await asyncio.sleep(0.1)
        kinds = rig.kinds()
        await rig.stop()
        svc.close()
        return kinds
    kinds = asyncio.run(main())
    assert kinds.count("resumed") == 5 and kinds.count("signed off") == 6     # the first connection signs


def test_a_large_download(tmp_path):
    blob = os.urandom(4_000_000)

    async def sender(reader, writer):
        writer.write(blob)
        await writer.drain()
        writer.close()

    async def main():
        svc, addr = await backend(sender)
        rig = await Rig(tmp_path).start([addr])
        port = await rig.listen()
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        got = await asyncio.wait_for(reader.read(), 30)
        writer.close()
        await rig.stop()
        return got
    assert asyncio.run(main()) == blob


def test_server_speaks_first_and_conversation(tmp_path):
    """Protocols where the server talks first (SMTP, MySQL ...) and ping-pong exchanges."""
    async def chatty(reader, writer):
        writer.write(b"220 hello\n")
        await writer.drain()
        while True:
            line = await reader.readline()
            if not line:
                break
            writer.write(b"you said " + line)
            await writer.drain()
        writer.close()

    async def main():
        svc, addr = await backend(chatty)
        rig = await Rig(tmp_path).start([addr])
        reader, writer = await asyncio.open_connection("127.0.0.1", await rig.listen())
        lines = [await asyncio.wait_for(reader.readline(), 10)]
        for i in range(20):
            writer.write(b"line %d\n" % i)
            await writer.drain()
            lines.append(await asyncio.wait_for(reader.readline(), 10))
        writer.close()
        await rig.stop()
        return lines
    lines = asyncio.run(main())
    assert lines[0] == b"220 hello\n" and lines[20] == b"you said line 19\n"


def test_many_connections_at_once(tmp_path):
    async def main():
        svc, addr = await backend(digest_service)
        rig = await Rig(tmp_path).start([addr])
        port = await rig.listen()
        payloads = [os.urandom(100_000 + i) for i in range(12)]
        results = await asyncio.gather(*(exchange(port, p) for p in payloads))
        ok = all(r == hashlib.sha256(p).digest() for r, p in zip(results, payloads))
        await asyncio.sleep(0.1)
        verdict = rig.target.verify_ledger()["ok"]
        rec = rig.target.ledger.get_device(rig.device.id)
        await rig.stop()
        return ok, verdict, rec
    ok, verdict, rec = asyncio.run(main())
    assert ok and verdict and rec.status == "active" and rec.k == 12      # enrollment is winding 0, then 12 sessions


def test_named_services(tmp_path):
    def tagger(tag):
        async def handler(reader, writer):
            writer.write(tag + await reader.read())
            await writer.drain()
            writer.close()
        return handler

    async def main():
        a, addr_a = await backend(tagger(b"A:"))
        b, addr_b = await backend(tagger(b"B:"))
        rig = await Rig(tmp_path).start([f"mqtt={addr_a}", f"http={addr_b}", addr_a])
        pm, ph, pd, px = (await rig.listen("mqtt"), await rig.listen("http"), await rig.listen(""),
                          await rig.listen("nope"))
        out = [await exchange(p, b"hi") for p in (pm, ph, pd, px)]
        await rig.stop()
        return out
    assert asyncio.run(main()) == [b"A:hi", b"B:hi", b"A:hi", b""]       # an unknown service is closed


def test_only_active_devices_reach_the_service(tmp_path):
    connections = []

    async def counting(reader, writer):
        connections.append(1)
        await digest_service(reader, writer)

    async def main():
        svc, addr = await backend(counting)
        rig = await Rig(tmp_path).start([addr])
        port = await rig.listen()
        assert await exchange(port, b"x") == hashlib.sha256(b"x").digest()
        rig.target.release(rig.device.id, "stolen")
        got = await exchange(port, b"y", read_timeout=15)
        await rig.stop()
        return got
    assert asyncio.run(main()) == b"" and len(connections) == 1


def test_devices_reach_only_the_services_granted_to_them(tmp_path):
    connections = []

    def tagger(tag):
        async def handler(reader, writer):
            connections.append(tag)
            writer.write(tag + await reader.read())
            await writer.drain()
            writer.close()
        return handler

    async def main():
        a, addr_a = await backend(tagger(b"A:"))
        b, addr_b = await backend(tagger(b"B:"))
        rig = await Rig(tmp_path).start([f"mqtt={addr_a}", f"http={addr_b}", addr_a], services=["mqtt"])
        pm, ph, pd = await rig.listen("mqtt"), await rig.listen("http"), await rig.listen("")
        out = [await exchange(p, b"hi") for p in (pm, ph, pd)]
        assert rig.target.grant(rig.device.id, ["http"]) == ["http", "mqtt"]
        out.append(await exchange(ph, b"hi"))                  # from its next connection
        assert rig.target.revoke(rig.device.id, ["mqtt"]) == ["http"]
        out.append(await exchange(pm, b"hi"))
        await rig.stop()
        return out, rig
    out, rig = asyncio.run(main())
    assert out == [b"A:hi", b"", b"", b"B:hi", b""]
    assert connections == [b"A:", b"B:"]                     # refused services were never connected
    refused = [e["detail"]["service"] for e in rig.target.ledger.events(rig.device.id, 1000)
               if e["kind"] == "service refused"]
    assert refused == ["http", "", "mqtt"]
    assert rig.target.verify_ledger()["ok"]


def test_enrollment_grants_the_tokens_services_and_rotation_keeps_them(world, tmp_path):
    t = world.target
    bundle = t.issue_token(1, 1, "a", "127.0.0.1:7300", services=["mqtt", "http"])
    dev, token = Device.create(tmp_path / "a", bundle)
    run(dev.enroll_handshake(token), t.handshake("10.0.0.9"))
    assert t.ledger.services_of(dev.id) == ["http", "mqtt"] and t.ledger.allows(dev.id, "mqtt")
    assert not t.ledger.allows(dev.id, "") and not t.ledger.allows(dev.id, "modbus")
    assert t.grant(dev.id, [EVERY_SERVICE]) == [EVERY_SERVICE, "http", "mqtt"] and t.ledger.allows(dev.id, "modbus")
    t.revoke(dev.id, [EVERY_SERVICE, "http"])
    assert [e["kind"] for e in t.ledger.events(dev.id, 100)][-2:] == ["services granted", "services revoked"]
    t.release(dev.id, "wiped")
    again = parse_bundle(t.issue_token(1, 1, "a again", "127.0.0.1:7300", services=["modbus"]))
    run(dev.enroll_handshake({"token_id": again["token_id"], "token": again["token"]}), t.handshake("10.0.0.9"))
    assert t.ledger.services_of(dev.id) == ["modbus"]                     # re-enrolling starts from the token
    succ = enroll_successor(world, tmp_path, dev, name="rotated")         # its token grants no services
    assert t.ledger.services_of(succ.id) == ["modbus"]
    with pytest.raises(TypeError):
        t.grant(dev.id, "mqtt")                                         # a string, not a list of names
    with pytest.raises(KeyError):
        t.grant("00" * 16, ["mqtt"])
    with pytest.raises(ValueError):
        parse_forwards([f"{EVERY_SERVICE}=127.0.0.1:1"])


def test_ledgers_from_before_service_permissions_keep_every_service(tmp_path):
    t = Target.init(tmp_path / "t")
    dev, token = Device.create(tmp_path / "d", t.issue_token(1, 1, "d", "127.0.0.1:7300"))
    run(dev.enroll_handshake(token), t.handshake("10.0.0.1"))
    unused = t.issue_token(1, 1, "later", "127.0.0.1:7300")
    t.ledger.db.executescript("""DROP TABLE services;
        CREATE TABLE old AS SELECT id, secret, suite, expires, used_by, created, label FROM tokens;
        DROP TABLE tokens; ALTER TABLE old RENAME TO tokens;""")          # the ledger as v0.3 left it
    t = Target.open(tmp_path / "t")
    assert t.ledger.services_of(dev.id) == [EVERY_SERVICE] and t.ledger.allows(dev.id, "anything")
    later, token = Device.create(tmp_path / "later", unused)
    run(later.enroll_handshake(token), t.handshake("10.0.0.2"))
    assert t.ledger.services_of(later.id) == [EVERY_SERVICE]
    t = Target.open(tmp_path / "t")                                     # upgraded once, not at every open
    grants = [e["detail"] for e in t.ledger.events(None, 1000) if e["kind"] == "services granted"]
    assert grants == [{"services": [EVERY_SERVICE], "reason": "enrolled before service permissions"}]
    assert t.verify_ledger()["ok"]


def test_plain_sessions_cannot_use_a_tunnel_target(tmp_path):
    connections = []

    async def counting(reader, writer):
        connections.append(1)
        writer.close()

    async def main():
        svc, addr = await backend(counting)
        rig = await Rig(tmp_path).start([addr])
        ch = await connect(rig.device)
        await ch.send(b"GET / HTTP/1.0\r\n\r\n")
        reply = await ch.recv(10)
        await rig.stop()
        return reply
    assert asyncio.run(main()) is None and not connections


def test_service_down_then_up(tmp_path):
    async def main():
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            free = s.getsockname()[1]
        rig = await Rig(tmp_path).start([f"127.0.0.1:{free}"])
        port = await rig.listen()
        first = await exchange(port, b"x", read_timeout=15)               # nothing listening yet
        svc = await asyncio.start_server(digest_service, "127.0.0.1", free)
        second = await exchange(port, b"x")
        await rig.stop()
        svc.close()
        return first, second, rig.target.ledger.get_device(rig.device.id).status
    first, second, status = asyncio.run(main())
    assert first == b"" and second == hashlib.sha256(b"x").digest() and status == "active"


def test_proxy_protocol_v2_names_the_device(tmp_path):
    headers = []

    async def reader_of_header(reader, writer):
        head = await reader.readexactly(16)
        body = await reader.readexactly(int.from_bytes(head[14:16], "big"))
        headers.append(head + body)
        writer.write(await reader.read())
        await writer.drain()
        writer.close()

    async def main():
        svc, addr = await backend(reader_of_header)
        rig = await Rig(tmp_path).start([addr], proxy_protocol=True)
        echoed = await exchange(await rig.listen(), b"payload")
        await rig.stop()
        return rig, echoed
    rig, echoed = asyncio.run(main())
    h = headers[0]
    assert echoed == b"payload"
    assert h[:12] == PROXY_V2_SIGNATURE and h[12] == 0x21 and h[13] == 0x11       # v2 PROXY, TCP over IPv4
    assert ipaddress.ip_address(h[16:20]) == ipaddress.ip_address("127.0.0.1")
    assert int.from_bytes(h[26:28], "big") == rig.port                           # the Target's port
    tlv = h[28:]
    assert tlv[0] == 0x05 and tlv[3:3 + int.from_bytes(tlv[1:3], "big")] == rig.device.id.encode()


def test_idle_and_close_timeouts(tmp_path):
    async def silent_after_eof(reader, writer):
        await reader.read()                     # reads to EOF, then never answers and never closes
        await asyncio.sleep(30)

    async def main():
        svc, addr = await backend(silent_after_eof)
        rig = await Rig(tmp_path).start([addr], idle_timeout=0.5, close_timeout=0.5)
        port = await rig.listen()
        t0 = time.monotonic()
        reader, writer = await asyncio.open_connection("127.0.0.1", port)        # sends nothing at all
        idle = await asyncio.wait_for(reader.read(), 10)
        t1 = time.monotonic()
        quiet = await exchange(port, b"hello", read_timeout=10)
        t2 = time.monotonic()
        await rig.stop()
        svc.close()
        return idle, t1 - t0, quiet, t2 - t1
    idle, idle_time, quiet, quiet_time = asyncio.run(main())
    assert idle == b"" and idle_time < 5 and quiet == b"" and quiet_time < 5


class QuietHTTPServer(http.server.ThreadingHTTPServer):
    """The standard library's HTTP server, minus the reverse-DNS lookup of its own address at
    startup (which can hang for 30 seconds on some machines)."""

    def server_bind(self):
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = "localhost", self.server_address[1]


class QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


def web_server(directory):
    httpd = QuietHTTPServer(("127.0.0.1", 0), lambda *a, **k: QuietHandler(*a, directory=str(directory), **k))
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd


def test_http_through_a_tunnel(tmp_path):
    (tmp_path / "www").mkdir()
    (tmp_path / "www" / "reading.json").write_text('{"temperature": 21.5}')
    httpd = web_server(tmp_path / "www")

    async def main():
        rig = await Rig(tmp_path).start([f"http=127.0.0.1:{httpd.server_address[1]}"])
        port = await rig.listen("http")
        loop = asyncio.get_running_loop()
        bodies = []
        for _ in range(3):
            bodies.append(await loop.run_in_executor(
                None, lambda: urllib.request.urlopen(f"http://127.0.0.1:{port}/reading.json", timeout=10).read()))
        await rig.stop()
        return bodies, rig.kinds()
    try:
        bodies, kinds = asyncio.run(main())
    finally:
        httpd.shutdown()
    assert bodies == [b'{"temperature": 21.5}'] * 3 and "resumed" in kinds


def _mosquitto():
    """The mosquitto MQTT broker and its standard clients, if installed."""
    broker = shutil.which("mosquitto") or next(
        (p for p in ("/opt/homebrew/sbin/mosquitto", "/opt/homebrew/opt/mosquitto/sbin/mosquitto",
                     "/usr/local/sbin/mosquitto", "/usr/sbin/mosquitto") if os.path.exists(p)), None)
    pub, sub = shutil.which("mosquitto_pub"), shutil.which("mosquitto_sub")
    if not (broker and pub and sub):
        if os.environ.get("HUM_REQUIRE_MOSQUITTO"):
            pytest.fail("mosquitto is required (HUM_REQUIRE_MOSQUITTO) but was not found")
        pytest.skip("mosquitto (an MQTT broker and clients) is not installed")
    return broker, pub, sub


def test_mqtt_through_a_tunnel(tmp_path):
    """A real MQTT broker and the standard MQTT clients, unchanged, over a Hum tunnel."""
    broker, pub, sub = _mosquitto()
    port = free_port()
    log_file = open(tmp_path / "mosquitto.log", "w")
    # No config file (some systems confine mosquitto to its own config directory): mosquitto 2
    # then listens on loopback only and accepts anonymous clients.
    proc = subprocess.Popen([broker, "-v", "-p", str(port)], stdout=log_file, stderr=subprocess.STDOUT)

    async def main():
        rig = await Rig(tmp_path).start([f"mqtt=127.0.0.1:{port}"])
        local = str(await rig.listen("mqtt"))
        for i in range(3):                                   # retained, so the subscriber gets them all
            p = await asyncio.create_subprocess_exec(pub, "-h", "127.0.0.1", "-p", local, "-q", "1", "-r",
                                                     "-t", f"sensors/unit/{i}", "-m", f"{20 + i}.5")
            assert await asyncio.wait_for(p.wait(), 20) == 0
        s_ = await asyncio.create_subprocess_exec(sub, "-h", "127.0.0.1", "-p", local, "-t", "sensors/#", "-v",
                                                  "-C", "3", stdout=asyncio.subprocess.PIPE)
        out, _ = await asyncio.wait_for(s_.communicate(), 20)
        await asyncio.sleep(0.2)
        await rig.stop()
        return out.decode().split("\n"), rig.kinds()
    try:
        try:
            wait_port(port)
        except AssertionError:
            log_file.flush()
            raise AssertionError(f"mosquitto ({broker}) did not start, exit code {proc.poll()}:\n"
                                 + (tmp_path / "mosquitto.log").read_text())
        lines, kinds = asyncio.run(main())
    finally:
        proc.terminate()
        proc.wait(10)
        log_file.close()
    assert sorted(x for x in lines if x) == ["sensors/unit/0 20.5", "sensors/unit/1 21.5", "sensors/unit/2 22.5"]
    assert kinds.count("resumed") >= 2


def test_parsing_addresses():
    assert parse_forwards(["mqtt=127.0.0.1:1883", "10.0.0.5:80"]) == {"mqtt": ("127.0.0.1", 1883),
                                                                         "": ("10.0.0.5", 80)}
    assert parse_forwards(["v6=[::1]:1883"]) == {"v6": ("::1", 1883)}
    for bad in ([], ["127.0.0.1"], ["a=1.2.3.4:1", "a=1.2.3.4:2"]):
        with pytest.raises(ValueError):
            parse_forwards(bad)
    assert parse_listens(["1883=mqtt", "0.0.0.0:8080", "[::1]:502=modbus"]) == [
        ("127.0.0.1", 1883, "mqtt"), ("0.0.0.0", 8080, ""), ("::1", 502, "modbus")]


# ------------------------------------------------------------------ command line
def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def wait_port(port):
    for _ in range(100):
        try:
            socket.create_connection(("127.0.0.1", port), 0.2).close()
            return
        except OSError:
            time.sleep(0.1)
    raise AssertionError(f"nothing listening on {port}")


def test_cli_tunnel(tmp_path):
    env = dict(os.environ, PYTHONPATH=str(ROOT), PYTHONUNBUFFERED="1")
    env.pop("HUM_TPM", None)

    def hum(*args):
        r = subprocess.run([sys.executable, "-m", "hum"] + [str(x) for x in args], capture_output=True, text=True,
                           env=env, timeout=60)
        assert r.returncode == 0, r.stdout + r.stderr
        return r.stdout

    www = tmp_path / "www"
    www.mkdir()
    (www / "index.html").write_text("hello from behind Hum")
    httpd = web_server(www)
    web, hum_port, local = httpd.server_address[1], free_port(), free_port()
    procs = []
    try:
        hum("target", "init", tmp_path / "t")
        procs.append(subprocess.Popen([sys.executable, "-m", "hum", "target", "serve", str(tmp_path / "t"), "--port",
                                       str(hum_port), "--forward", f"web=127.0.0.1:{web}"], env=env,
                                      stdout=open(tmp_path / "target.log", "w"), stderr=subprocess.STDOUT))
        wait_port(web)
        wait_port(hum_port)
        bundle = hum("target", "token", tmp_path / "t", "--address", f"127.0.0.1:{hum_port}",
                     "--service", "web").split()[0]
        dev_id = hum("source", "enroll", tmp_path / "d", bundle).split()[2]
        procs.append(subprocess.Popen([sys.executable, "-m", "hum", "source", "tunnel", str(tmp_path / "d"),
                                       f"{local}=web"], env=env, stdout=open(tmp_path / "device.log", "w"),
                                      stderr=subprocess.STDOUT))
        wait_port(local)
        for _ in range(2):
            assert urllib.request.urlopen(f"http://127.0.0.1:{local}/", timeout=10).read() == b"hello from behind Hum"
        time.sleep(0.5)
    finally:
        for p in reversed(procs):
            p.terminate()
            p.wait(10)
        httpd.shutdown()
    target_log, device_log = (tmp_path / "target.log").read_text(), (tmp_path / "device.log").read_text()
    assert "forwarding web -> 127.0.0.1" in target_log and "tunnel to web 127.0.0.1" in target_log
    assert f"Tunnel 127.0.0.1:{local} -> web" in device_log and "resumed" in device_log
    assert "session" in hum("target", "log", tmp_path / "t")
    assert "tunnel services: web" in hum("target", "devices", tmp_path / "t")
    assert "may use: none" in hum("target", "revoke", tmp_path / "t", dev_id, "web")
    assert "may use: every service" in hum("target", "grant", tmp_path / "t", dev_id, "*")
