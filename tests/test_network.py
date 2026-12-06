"""Hum over real TCP connections, and the command-line tool end to end."""
import asyncio
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

from hum import Device, Rejected, Target, connect, enroll, serve

ROOT = Path(__file__).resolve().parents[1]


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


@pytest.mark.parametrize("suite", [1, 2, 3])
def test_tcp_end_to_end(tmp_path, suite):
    async def main():
        t = Target.init(tmp_path / "t")
        seen = []

        async def handler(device_id, data):
            seen.append(device_id)
            return data.upper()
        server = await serve(t, handler, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        dev, token = Device.create(tmp_path / "d", t.issue_token(suite, 1, "net", f"127.0.0.1:{port}"))
        ch = await enroll(dev, token)
        await ch.close()
        for i in range(3):
            ch = await connect(dev)
            await ch.send(b"hello %d" % i)
            assert await ch.recv(5) == b"HELLO %d" % i
            await ch.close()
        # a clone is refused over the network too, once the histories diverge
        os.system(f"cp -R '{tmp_path / 'd'}' '{tmp_path / 'clone'}'")
        clone = Device.load(tmp_path / "clone")
        ch = await connect(dev); await ch.close()
        ch = await connect(dev); await ch.close()
        with pytest.raises(Rejected):
            await connect(clone)
        server.close()
        await server.wait_closed()
        return dev, seen, t
    dev, seen, t = asyncio.run(main())
    assert len(seen) == 3 and set(seen) == {dev.id}
    assert t.ledger.get_device(dev.id).status == "quarantined"


@pytest.mark.parametrize("suite", [1, 3])
def test_sign_off_and_resume_over_tcp(tmp_path, suite):
    async def main():
        t = Target.init(tmp_path / "t")

        async def handler(device_id, data):
            return b"got " + data
        server = await serve(t, handler, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        dev, token = Device.create(tmp_path / "d", t.issue_token(suite, 1, "net", f"127.0.0.1:{port}"))
        await (await enroll(dev, token)).close()

        ch = await connect(dev)
        assert not ch.resumed
        await ch.send(b"a")
        assert await ch.recv(5) == b"got a"
        assert await ch.sign_off()                       # Checkpoint Token received
        saved = dict(dev.state["checkpoint"])

        ch = await connect(dev)                          # resumes: no device signature
        assert ch.resumed and ch.winding_count == 2
        await ch.send(b"b")
        assert await ch.recv(5) == b"got b"
        await ch.close()                                 # a plain close leaves no token

        assert dev.checkpoint is None
        dev.state["checkpoint"] = saved                  # an already-used token...
        dev._save()
        ch = await connect(dev)                          # ...is declined, and connect falls back
        assert not ch.resumed and ch.winding_count == 3
        await ch.send(b"c")
        assert await ch.recv(5) == b"got c"
        await ch.close()
        server.close()
        await server.wait_closed()
        return t, dev
    t, dev = asyncio.run(main())
    rec = t.ledger.get_device(dev.id)
    assert rec.status == "active" and rec.k == dev.winding.k == 3
    assert [e["kind"] for e in t.ledger.events(dev.id, 100)].count("resumed") == 1


def test_cli_end_to_end(tmp_path):
    env = dict(os.environ, PYTHONPATH=str(ROOT))
    hum = [sys.executable, "-m", "hum"]

    def run(*args):
        r = subprocess.run(hum + list(args), capture_output=True, text=True, env=env, timeout=60)
        assert r.returncode == 0, r.stderr
        return r.stdout

    port = free_port()
    run("target", "init", str(tmp_path / "t"))
    bundle = run("target", "token", str(tmp_path / "t"), "--address", f"127.0.0.1:{port}", "--suite", "pq").strip()
    server = subprocess.Popen(hum + ["target", "serve", str(tmp_path / "t"), "--port", str(port)],
                              env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    try:
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", port), 0.2).close()
                break
            except OSError:
                time.sleep(0.1)
        assert "Enrolled device" in run("source", "enroll", str(tmp_path / "d"), bundle, "--key-type", "p256")
        assert "winding 1: received: hello there" in run("source", "send", str(tmp_path / "d"), "hello", "there")
        assert "suspended" in run("target", "devices", str(tmp_path / "t"))           # signed off
        assert "resumable_until" in run("source", "status", str(tmp_path / "d"))
        assert "winding 2 (resumed): received: again" in run("source", "send", str(tmp_path / "d"), "again")
        assert "winding 3: received: in full" in run("source", "send", str(tmp_path / "d"), "in", "full", "--full")
        status = run("source", "status", str(tmp_path / "d"))
        assert '"winding_count": 3' in status and "resumable_until" not in status
        listing = run("target", "devices", str(tmp_path / "t"))
        assert "active" in listing and " 3 " in listing
        log = run("target", "log", str(tmp_path / "t"))
        assert "signed off" in log and "resumed" in log
        assert "intact" in run("target", "log", str(tmp_path / "t"), "--verify")
    finally:
        server.terminate()
        server.wait(10)
