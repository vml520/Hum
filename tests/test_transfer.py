"""Change of owner: the old owner closes the identity and hands over a signed history; the
device enrolls with the new owner under a brand-new key, which its old key vouches for once."""
import json
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

from conftest import World, run
from hum import Device, SoftwareAnchor
from hum.ledger import ACTIVE, RELEASED, TRANSFERRED
from hum.source import Rejected
from hum.wire import Msg, ProtocolError, decode

ROOT = Path(__file__).resolve().parents[1]


def owners(tmp_path):
    return World(tmp_path / "old"), World(tmp_path / "new")


def enroll_successor(new, tmp_path, old_dev, name="successor", replaces="same", **hooks):
    bundle = new.target.issue_token(1, 1, name, "127.0.0.1:7300")
    dev, token = Device.create(tmp_path / name, bundle)
    hs = dev.enroll_handshake(token, old_dev if replaces == "same" else replaces)
    run(hs, new.target.handshake("10.1.1.1"), **hooks)
    return dev


def test_change_of_owner_end_to_end(tmp_path):
    old, new = owners(tmp_path)
    dev = old.new_device()
    for _ in range(3):
        old.session(dev)
    old.sign_off(dev, old.session(dev))

    cert = old.target.transfer(dev.id, "sold to the new owner")
    assert old.record(dev).status == TRANSFERRED
    assert old.target.ledger.get_checkpoint(dev.id) is None
    with pytest.raises(Rejected):
        old.session(dev)                              # the old owner's service no longer accepts it

    succ = enroll_successor(new, tmp_path, dev)
    assert succ.id != dev.id and succ.anchor.public_bytes() != dev.anchor.public_bytes()   # brand-new key
    link = new.target.ledger.get_succession(succ.id)
    assert link["prev_id"] == dev.id and link["history"] is None

    h = new.target.import_history(succ.id, cert, old.target.anchor.public_bytes())
    assert h["previous_device"] == dev.id and h["status_before"] == ACTIVE
    assert h["events"]["session"] == 4 and h["events"]["enrolled"] == 1 and "fork detected" not in h["events"]
    assert new.target.ledger.get_succession(succ.id)["history"]["previous_device"] == dev.id
    assert [e["kind"] for e in new.target.ledger.events(succ.id, 100)] == ["enrolled", "history imported"]

    dev.retire()                                      # the old key is destroyed on the device
    assert not (dev.dir / "device.key").exists() and not (dev.dir / "device.json").exists()
    new.session(succ)
    assert new.record(succ).status == ACTIVE and new.record(succ).k == 1
    assert new.target.verify_ledger()["ok"] and old.target.verify_ledger()["ok"]


def test_the_history_shows_forks_and_quarantine(tmp_path):
    old, new = owners(tmp_path)
    dev = old.new_device()
    clone = old.clone(dev, "clone")
    old.session(clone)
    with pytest.raises(Rejected):
        old.session(dev)                              # fork: quarantined
    cert = old.target.transfer(dev.id)
    succ = enroll_successor(new, tmp_path, dev)
    h = new.target.import_history(succ.id, cert, old.target.anchor.public_bytes())
    assert h["status_before"] == "quarantined" and h["events"]["fork detected"] == 1


def test_the_certificate_must_be_genuine(tmp_path):
    old, new = owners(tmp_path)
    dev = old.new_device()
    cert = old.target.transfer(dev.id)
    succ = enroll_successor(new, tmp_path, dev)
    key = old.target.anchor.public_bytes()

    with pytest.raises(ValueError, match="not from the Target"):
        new.target.import_history(succ.id, cert, new.target.anchor.public_bytes())
    bad = json.loads(json.dumps(cert))
    bad["event"]["detail"] = bad["event"]["detail"].replace('"status_before":"active"', '"status_before":"pristine"')
    with pytest.raises(ValueError, match="not in the previous owner's signed log"):
        new.target.import_history(succ.id, bad, key)
    bad = json.loads(json.dumps(cert))
    bad["head"]["size"] += 1
    with pytest.raises(ValueError, match="signed head does not verify"):
        new.target.import_history(succ.id, bad, key)
    bad = json.loads(json.dumps(cert))
    bad["proof"] = bad["proof"][:-1]
    with pytest.raises(ValueError):
        new.target.import_history(succ.id, bad, key)
    assert new.target.ledger.get_succession(succ.id)["history"] is None


def test_a_history_attaches_only_to_the_identity_the_device_proved(tmp_path):
    old, new = owners(tmp_path)
    dev, other = old.new_device(), old.new_device()
    cert = old.target.transfer(dev.id)
    old.target.transfer(other.id)

    plain = enroll_successor(new, tmp_path, None, name="plain", replaces=None)   # no succession proof
    with pytest.raises(ValueError, match="never proved"):
        new.target.import_history(plain.id, cert, old.target.anchor.public_bytes())
    wrong = enroll_successor(new, tmp_path, other, name="wrong")                  # succeeded a different identity
    with pytest.raises(ValueError, match="different identity"):
        new.target.import_history(wrong.id, cert, old.target.anchor.public_bytes())


class Impostor:
    """Claims someone else's public key, but can only sign with its own."""
    kind, key_type = "software", 1

    def __init__(self, claimed_pub, sign_with=None, fixed_sig=None):
        self.pub, self.key, self.fixed = claimed_pub, sign_with or SoftwareAnchor.generate(), fixed_sig

    def public_bytes(self):
        return self.pub

    def sign(self, msg):
        return self.fixed if self.fixed is not None else self.key.sign(msg)


def test_claiming_a_previous_identity_needs_its_key(tmp_path):
    old, new = owners(tmp_path)
    victim = old.new_device()
    cert = old.target.transfer(victim.id)
    bundle = new.target.issue_token(1, 1, "thief", "127.0.0.1:7300")
    thief, token = Device.create(tmp_path / "thief", bundle)
    with pytest.raises(Rejected):
        run(thief.enroll_handshake(token, Impostor(victim.anchor.public_bytes())), new.target.handshake("6.6.6.6"))
    assert new.target.ledger.get_device(thief.id) is None
    assert new.target.ledger.get_token(token["token_id"].hex())["used_by"] is None   # the bundle is still usable
    run(thief.enroll_handshake(token), new.target.handshake("6.6.6.6"))              # (as a plain enrollment)
    with pytest.raises(ValueError):
        new.target.import_history(thief.id, cert, old.target.anchor.public_bytes())


def test_a_succession_signature_cannot_be_reused(tmp_path):
    old, new = owners(tmp_path)
    dev = old.new_device()
    seen = {}

    def capture(m):
        _, f = decode(m, Msg.SUCCESSION_PROOF)
        seen["prev_sig"] = f["prev_sig"]
        return m
    enroll_successor(new, tmp_path, dev, m3=capture)
    bundle = new.target.issue_token(1, 1, "replay", "127.0.0.1:7300")
    thief, token = Device.create(tmp_path / "replay", bundle)
    replay = Impostor(dev.anchor.public_bytes(), fixed_sig=seen["prev_sig"])
    with pytest.raises(Rejected):
        run(thief.enroll_handshake(token, replay), new.target.handshake("6.6.6.6"))
    assert new.target.ledger.get_device(thief.id) is None


@pytest.mark.parametrize("offset", range(5, 220, 9))
def test_altered_succession_proofs_are_refused(tmp_path, offset):
    old, new = owners(tmp_path)
    dev = old.new_device()

    def alter(m):
        b = bytearray(m)
        b[offset % len(b)] ^= 0x20
        return bytes(b)
    try:
        enroll_successor(new, tmp_path, dev, m3=alter)
    except (ProtocolError, Rejected):
        pass
    for rec in new.target.ledger.devices():           # nothing half-linked, nothing mislinked
        link = new.target.ledger.get_succession(rec.id)
        assert link is None or link["prev_id"] == dev.id


def test_key_rotation_with_the_same_owner(world, tmp_path):
    dev = world.new_device()
    world.session(dev)
    succ = enroll_successor(world, tmp_path, dev, name="rotated")
    assert world.record(dev).status == RELEASED and succ.id in world.record(dev).note
    with pytest.raises(Rejected):
        world.session(dev)                            # the old key no longer gets in
    world.session(succ)
    assert world.target.ledger.get_succession(succ.id)["prev_id"] == dev.id


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_cli_change_of_owner(tmp_path):
    env = dict(os.environ, PYTHONPATH=str(ROOT))
    env.pop("HUM_TPM", None)

    def hum(*args, ok=True):
        r = subprocess.run([sys.executable, "-m", "hum"] + [str(x) for x in args], capture_output=True, text=True,
                           env=env, timeout=60)
        assert (r.returncode == 0) == ok, r.stdout + r.stderr
        return r.stdout

    servers = []

    def owner(name):
        port = free_port()
        key = [ln.split()[-1] for ln in hum("target", "init", tmp_path / name).splitlines() if "identity key" in ln][0]
        servers.append(subprocess.Popen([sys.executable, "-m", "hum", "target", "serve", str(tmp_path / name),
                                         "--port", str(port)], env=env, stdout=subprocess.DEVNULL,
                                        stderr=subprocess.DEVNULL))
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", port), 0.2).close()
                break
            except OSError:
                time.sleep(0.1)
        bundle = hum("target", "token", tmp_path / name, "--address", f"127.0.0.1:{port}").split()[0]
        return key, bundle

    try:
        old_key, old_bundle = owner("seller")
        hum("source", "enroll", tmp_path / "unit", old_bundle)
        hum("source", "send", tmp_path / "unit", "reading", "one")
        old_id = json.loads(hum("source", "status", tmp_path / "unit"))["device_id"]

        (tmp_path / "history.json").write_text(hum("target", "transfer", tmp_path / "seller", old_id, "--note", "sold"))
        out = hum("audit", tmp_path / "history.json", "--key", old_key)            # the buyer checks it first
        assert "FAIL" not in out and "1 sessions, 0 forks" in out
        assert "transferred" in hum("target", "devices", tmp_path / "seller")

        _, new_bundle = owner("buyer")
        out = hum("source", "enroll", tmp_path / "unit-new", new_bundle, "--replaces", tmp_path / "unit")
        assert f"It replaces {old_id}" in out
        assert not (tmp_path / "unit" / "device.key").exists()                     # old key destroyed
        new_id = json.loads(hum("source", "status", tmp_path / "unit-new"))["device_id"]
        assert new_id != old_id

        out = hum("target", "import-history", tmp_path / "buyer", new_id, tmp_path / "history.json", "--key", old_key)
        assert "History verified" in out
        listing = hum("target", "devices", tmp_path / "buyer")
        assert f"replaces {old_id[:12]}" in listing and "1 sessions, 0 forks" in listing
        assert "winding 1" in hum("source", "send", tmp_path / "unit-new", "hello", "new", "owner")
        wrong_key = "00" * (len(old_key) // 2)
        hum("target", "import-history", tmp_path / "buyer", new_id, tmp_path / "history.json", "--key", wrong_key,
            ok=False)
    finally:
        for s in servers:
            s.terminate()
            s.wait(10)
