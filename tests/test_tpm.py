"""The TPM 2.0 anchor, tested against swtpm, the software TPM (libtpms).

Each test starts its own swtpm processes: separate, fresh TPMs with their own state. These
tests skip when swtpm isn't installed, unless HUM_REQUIRE_SWTPM=1 (as in CI), where a missing
swtpm is a failure.
"""
import json
import os
import shutil
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

from conftest import World, run
from hum import Device, Rejected, Target, TpmAnchor, TpmError
from hum import tpm as tpmlib
from hum.anchors import new_anchor
from hum.crypto import ED25519, P256, verify

ROOT = Path(__file__).resolve().parents[1]
SWTPM = shutil.which("swtpm")


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class SoftwareTpm:
    """One swtpm process. stop() and start() keep its state, like a power cycle."""

    def __init__(self, state: Path):
        self.state = state
        state.mkdir(parents=True, exist_ok=True)
        self.proc = None
        self.start()

    def start(self) -> None:
        self.port, ctrl = free_port(), free_port()
        self.proc = subprocess.Popen(
            [SWTPM, "socket", "--tpm2", "--tpmstate", f"dir={self.state}",
             "--server", f"type=tcp,port={self.port},bindaddr=127.0.0.1",
             "--ctrl", f"type=tcp,port={ctrl},bindaddr=127.0.0.1",
             "--flags", "not-need-init,startup-clear"],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        for _ in range(100):
            if self.proc.poll() is not None:
                raise RuntimeError("swtpm failed to start: " + self.proc.stderr.read().decode(errors="replace"))
            try:
                socket.create_connection(("127.0.0.1", self.port), 0.2).close()
                return
            except OSError:
                time.sleep(0.05)
        raise RuntimeError("swtpm did not start listening")

    @property
    def tcti(self) -> str:
        return f"swtpm:host=127.0.0.1,port={self.port}"

    def stop(self) -> None:
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(10)
            except subprocess.TimeoutExpired:          # a busy CI machine: don't fail the test over it
                self.proc.kill()
                self.proc.wait(10)
        if self.proc:
            self.proc.stderr.close()


@pytest.fixture
def swtpm(tmp_path):
    if not SWTPM:
        if os.environ.get("HUM_REQUIRE_SWTPM"):
            pytest.fail("HUM_REQUIRE_SWTPM is set but swtpm is not installed")
        pytest.skip("swtpm (software TPM) is not installed")
    started = []

    def make(name="tpm"):
        t = SoftwareTpm(tmp_path / ("swtpm-" + name))
        started.append(t)
        return t

    yield make
    for t in started:
        t.stop()


def tpm_device(world, tmp_path, name, tcti, suite=1):
    bundle = world.target.issue_token(suite, 1, name, "127.0.0.1:7300")
    dev, token = Device.create(tmp_path / name, bundle, anchor="tpm", tpm=tcti)
    run(dev.enroll_handshake(token), world.target.handshake("10.0.0.1"))
    return dev


# ------------------------------------------------------------------ the key itself
def test_identity_key_is_made_and_used_inside_the_tpm(swtpm):
    tpm = swtpm()
    with tpmlib.Tpm(tpm.tcti) as t:
        info = t.describe()
    assert info["family"] == "2.0" and info["manufacturer"]

    a = TpmAnchor.generate(tpm.tcti)
    assert a.key_type == P256 and len(a.public_bytes()) == 65
    sig = a.sign(b"temperature 21.4")
    assert verify(P256, a.public_bytes(), sig, b"temperature 21.4")
    assert not verify(P256, a.public_bytes(), sig, b"temperature 99.9")

    attrs = tpmlib.parse_ecc_public(a._public).attributes       # what the TPM says about the key
    for required in (tpmlib.FIXED_TPM, tpmlib.FIXED_PARENT, tpmlib.SENSITIVE_DATA_ORIGIN, tpmlib.SIGN):
        assert attrs & required


def test_key_file_survives_a_power_cycle(swtpm, tmp_path):
    tpm = swtpm()
    a = TpmAnchor.generate(tpm.tcti)
    a.save(tmp_path / "id.tpmkey")
    assert b"PRIVATE KEY" not in (tmp_path / "id.tpmkey").read_bytes()
    tpm.stop()
    tpm.start()                                                   # same TPM, new port
    b = TpmAnchor.load(tmp_path / "id.tpmkey", tpm.tcti)
    assert b.public_bytes() == a.public_bytes()
    assert verify(P256, b.public_bytes(), b.sign(b"still me"), b"still me")


def test_key_file_is_useless_with_any_other_tpm(swtpm, tmp_path):
    home, other = swtpm("home"), swtpm("other")
    TpmAnchor.generate(home.tcti).save(tmp_path / "id.tpmkey")
    stolen = TpmAnchor.load(tmp_path / "id.tpmkey", other.tcti)
    with pytest.raises(TpmError) as e:
        stolen.sign(b"let me in")
    assert e.value.rc is not None and "different TPM" in str(e.value)


def test_a_signature_that_does_not_verify_is_never_used(swtpm, monkeypatch):
    tpm = swtpm()
    a = TpmAnchor.generate(tpm.tcti)
    real_sign = tpmlib.Tpm.sign
    monkeypatch.setattr(tpmlib.Tpm, "sign", lambda self, h, digest: real_sign(self, h, bytes(32)))
    with pytest.raises(TpmError, match="does not match"):
        a.sign(b"hello")


# ------------------------------------------------------------------ the protocol with TPM anchors
@pytest.mark.parametrize("suite", [1, 2, 3])
def test_tpm_device_enrolls_and_runs_sessions(swtpm, tmp_path, suite):
    tpm = swtpm()
    w = World(tmp_path)
    dev = tpm_device(w, tmp_path, "sensor", tpm.tcti, suite)
    assert (tmp_path / "sensor" / "device.tpmkey").exists()
    assert not (tmp_path / "sensor" / "device.key").exists()
    for _ in range(3):
        w.session(dev)
    rec = w.record(dev)
    assert (rec.status, rec.k, rec.key_type, rec.suite) == ("active", 3, P256, suite)
    again = Device.load(tmp_path / "sensor")                       # finds its TPM from the key file
    assert again.describe()["anchor"] == "tpm" and again.describe()["tpm"] == tpm.tcti
    w.session(again)
    assert w.record(dev).k == 4


def test_copied_device_files_cannot_authenticate(swtpm, tmp_path):
    home, elsewhere = swtpm("home"), swtpm("elsewhere")
    w = World(tmp_path)
    dev = tpm_device(w, tmp_path, "sensor", home.tcti)
    w.session(dev)

    shutil.copytree(dev.dir, tmp_path / "copy")                    # everything on the device's disk
    clone = Device.load(tmp_path / "copy", tpm=elsewhere.tcti)
    with pytest.raises(TpmError):
        w.session(clone)                                          # can't sign: the key isn't there

    assert (w.record(dev).status, w.record(dev).k) == ("active", 1)
    w.session(dev)                                                # the real device carries on
    assert (w.record(dev).status, w.record(dev).k) == ("active", 2)


def test_a_cloned_software_tpm_is_still_caught_by_the_winding(swtpm, tmp_path):
    """swtpm keeps its secrets in a state file, so copying that file copies the TPM. That's
    why swtpm is for testing only. Even then, the winding exposes the copy."""
    home = swtpm("home")
    w = World(tmp_path)
    dev = tpm_device(w, tmp_path, "sensor", home.tcti)
    w.session(dev)
    home.stop()
    shutil.copytree(home.state, tmp_path / "swtpm-copied")
    shutil.copytree(dev.dir, tmp_path / "copy")
    home.start()
    copied = SoftwareTpm(tmp_path / "swtpm-copied")
    try:
        clone = Device.load(tmp_path / "copy", tpm=copied.tcti)
        w.session(clone)                                          # the copy gets in once
        with pytest.raises(Rejected):
            w.session(Device.load(dev.dir, tpm=home.tcti))        # then the original exposes the fork
        assert w.record(dev).status == "quarantined"
    finally:
        copied.stop()


def test_target_and_device_both_in_tpms(swtpm, tmp_path):
    server_tpm, device_tpm = swtpm("server"), swtpm("device")
    Target.init(tmp_path / "t", anchor="tpm", tpm=server_tpm.tcti)
    assert (tmp_path / "t" / "target.tpmkey").exists() and not (tmp_path / "t" / "target.key").exists()
    t = Target.open(tmp_path / "t")                                # finds its TPM from the key file
    assert t.anchor.kind == "tpm"
    dev, token = Device.create(tmp_path / "d", t.issue_token(2, 1, "d", "127.0.0.1:7300"),
                               anchor="tpm", tpm=device_tpm.tcti)
    run(dev.enroll_handshake(token), t.handshake("10.0.0.1"))
    run(dev.session_handshake(), t.handshake("10.0.0.1"))
    assert t.ledger.get_device(dev.id).k == 1
    assert t.ledger.events(limit=1000)[0]["detail"]["anchor"] == "tpm"


def test_tpm_device_keeps_its_checkpoint_in_memory_only(swtpm, tmp_path, monkeypatch):
    """A Checkpoint Token is a bearer secret. On disk it would let a copy of the device's files
    authenticate without the TPM, so a TPM device holds it in memory only."""
    tpm = swtpm()
    w = World(tmp_path)
    dev = tpm_device(w, tmp_path, "sensor", tpm.tcti)
    assert w.sign_off(dev, w.session(dev)) is not None
    assert "checkpoint" not in (tmp_path / "sensor" / "device.json").read_text()
    signs = []
    real = TpmAnchor.sign
    monkeypatch.setattr(TpmAnchor, "sign", lambda self, msg: signs.append(1) or real(self, msg))
    w.resume(dev)                                                 # same process: resumes, no TPM signature
    assert signs == [] and w.record(dev).k == 2
    w.sign_off(dev, w.session(dev))
    assert Device.load(tmp_path / "sensor").checkpoint is None   # a restart (or a copy) has no token


def test_change_of_owner_with_tpm_keys(swtpm, tmp_path):
    """The old TPM key signs the succession once; the new identity is a new key in the TPM, made
    under the new owner; then the old key blob is destroyed."""
    tpm = swtpm()
    old, new = World(tmp_path / "old"), World(tmp_path / "new")
    dev = tpm_device(old, tmp_path, "unit", tpm.tcti)
    old.session(dev)
    cert = old.target.transfer(dev.id)
    bundle = new.target.issue_token(2, 1, "unit", "127.0.0.1:7300")
    succ, token = Device.create(tmp_path / "unit-new", bundle, anchor="tpm", tpm=tpm.tcti)
    run(succ.enroll_handshake(token, dev), new.target.handshake("10.0.0.2"))
    assert succ.anchor.public_bytes() != dev.anchor.public_bytes()
    dev.retire()
    assert not (tmp_path / "unit" / "device.tpmkey").exists()
    h = new.target.import_history(succ.id, cert, old.target.anchor.public_bytes())
    assert h["events"]["session"] == 1 and h["key_type"] == "p256"
    new.session(succ)
    assert new.record(succ).k == 1


def test_tunnel_from_a_tpm_device_resumes_from_memory(swtpm, tmp_path):
    """A long-running tunnel keeps a TPM device's Checkpoint Tokens in memory, so connections
    after the first resume without the TPM signing."""
    import asyncio
    import hashlib
    from test_tunnel import Rig, backend, digest_service, exchange
    tpm = swtpm()

    async def main():
        svc, addr = await backend(digest_service)
        rig = await Rig(tmp_path).start([addr], anchor="tpm", tpm=tpm.tcti)
        port = await rig.listen()
        signs = []
        real_sign = rig.device.anchor.sign
        rig.device.anchor.sign = lambda msg: signs.append(1) or real_sign(msg)
        for i in range(4):
            assert await exchange(port, b"reading %d" % i) == hashlib.sha256(b"reading %d" % i).digest()
        await rig.stop()
        svc.close()
        return rig, signs
    rig, signs = asyncio.run(main())
    assert len(signs) == 1 and rig.kinds().count("resumed") == 3
    assert "checkpoint" not in json.loads((rig.device.dir / "device.json").read_text())   # never on disk


def test_cli_with_tpm_anchors(swtpm, tmp_path):
    tpm = swtpm()
    env = dict(os.environ, PYTHONPATH=str(ROOT))
    env.pop("HUM_TPM", None)
    hum = [sys.executable, "-m", "hum"]

    def cli(*args, ok=True):
        r = subprocess.run(hum + list(args), capture_output=True, text=True, env=env, timeout=60)
        assert (r.returncode == 0) == ok, r.stderr
        return r.stdout + r.stderr

    assert "OK" in cli("tpm", "check", "--tpm", tpm.tcti)
    port = free_port()
    cli("target", "init", str(tmp_path / "t"))
    bundle = cli("target", "token", str(tmp_path / "t"), "--address", f"127.0.0.1:{port}").split()[0]
    assert "ECDSA P-256" in cli("source", "enroll", str(tmp_path / "x"), bundle, "--anchor", "tpm",
                                "--key-type", "ed25519", "--tpm", tpm.tcti, ok=False)
    server = subprocess.Popen(hum + ["target", "serve", str(tmp_path / "t"), "--port", str(port)],
                              env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", port), 0.2).close()
                break
            except OSError:
                time.sleep(0.1)
        out = cli("source", "enroll", str(tmp_path / "d"), bundle, "--anchor", "tpm", "--tpm", tpm.tcti)
        assert "inside the TPM" in out
        assert "winding 1: received: hello" in cli("source", "send", str(tmp_path / "d"), "hello")
        assert '"anchor": "tpm"' in cli("source", "status", str(tmp_path / "d"))
    finally:
        server.terminate()
        server.wait(10)


# ------------------------------------------------------------------ no TPM needed
def test_tpm_interface_names():
    assert tpmlib.parse_tcti("device:/dev/tpmrm0") == ("device", "/dev/tpmrm0")
    assert tpmlib.parse_tcti("device") == ("device", "/dev/tpmrm0")
    assert tpmlib.parse_tcti("/dev/tpm0") == ("device", "/dev/tpm0")
    assert tpmlib.parse_tcti("swtpm:host=10.0.0.5,port=2400") == ("tcp", "10.0.0.5", 2400)
    assert tpmlib.parse_tcti("swtpm:") == ("tcp", "localhost", 2321)
    assert tpmlib.parse_tcti("swtpm:path=/run/tpm.sock") == ("unix", "/run/tpm.sock")
    for bad in ("tbs", "mssim:host=x", "swtpm:host", "swtpm:color=blue"):
        with pytest.raises(ValueError):
            tpmlib.parse_tcti(bad)


def test_which_tpm_is_used(monkeypatch):
    monkeypatch.delenv("HUM_TPM", raising=False)
    assert tpmlib.resolve_tcti() == "device:/dev/tpmrm0"
    assert tpmlib.resolve_tcti(None, "swtpm:port=1") == "swtpm:port=1"
    monkeypatch.setenv("HUM_TPM", "swtpm:port=2")
    assert tpmlib.resolve_tcti(None, "swtpm:port=1") == "swtpm:port=2"
    assert tpmlib.resolve_tcti("swtpm:port=3", "swtpm:port=1") == "swtpm:port=3"


def test_tpm_anchors_sign_with_p256_only():
    with pytest.raises(ValueError, match="P-256"):
        new_anchor("tpm", ED25519, "swtpm:port=1")


def test_unreachable_tpm_is_a_clear_error():
    with pytest.raises(TpmError, match="cannot reach the TPM"):
        TpmAnchor.generate(f"swtpm:host=127.0.0.1,port={free_port()}")


class FakeLink:
    def __init__(self, *responses):
        self.responses = list(responses)
        self.fd = None
        self.sock = object()

    def transact(self, cmd):
        return self.responses.pop(0)

    def close(self):
        self.sock = None


def fake_tpm(*responses):
    t = tpmlib.Tpm.__new__(tpmlib.Tpm)
    t.tcti, t._link, t._loaded = "fake", FakeLink(*responses), []
    return t


@pytest.mark.parametrize("response", [
    b"",                                                   # nothing
    b"\x80\x01\x00\x00",                                   # truncated header
    b"\x80\x01\x00\x00\x00\x20\x00\x00\x00\x00",           # size field disagrees
    b"\x80\x02\x00\x00\x00\x10\x00\x00\x00\x00\x00\x00",   # session tag, parameters cut short
])
def test_malformed_tpm_responses_are_refused(response):
    with pytest.raises(TpmError, match="malformed"):
        fake_tpm(response).sign(0x80000001, bytes(32))


def test_tpm_error_codes_are_explained():
    integrity_on_param_1 = 0x9F | 0x40 | 0x100
    t = fake_tpm(b"\x80\x01\x00\x00\x00\x0a" + integrity_on_param_1.to_bytes(4, "big"))
    with pytest.raises(TpmError, match="different TPM") as e:
        t.sign(0x80000001, bytes(32))
    assert e.value.rc == integrity_on_param_1
    assert tpmlib.rc_text(0x123) == "TPM error 0x123"


def test_tpm_busy_answers_are_retried():
    retry = b"\x80\x01\x00\x00\x00\x0a\x00\x00\x09\x22"
    ok = b"\x80\x01\x00\x00\x00\x0a\x00\x00\x00\x00"
    t = fake_tpm(retry, retry, ok)
    t.flush(0x80000001)
    assert t._link.responses == []
