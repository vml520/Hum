"""The protocol working as intended: every suite and key type, the winding, sessions."""
import pytest

from conftest import World, run
from hum.crypto import SUITES
from hum.wire import ProtocolError


@pytest.mark.parametrize("suite", sorted(SUITES))
@pytest.mark.parametrize("key_type", [1, 2])
def test_every_suite_and_key_type(tmp_path, suite, key_type):
    w = World(tmp_path, suite=suite, key_type=key_type)
    dev = w.new_device(key_type=key_type)
    assert dev.winding.k == 0 and w.record(dev).k == 0
    for n in range(1, 4):
        ds, ts = w.session(dev)
        assert ds.k == ts.k == n == dev.winding.k == w.record(dev).k
        assert ts.open(ds.seal(b"from device")) == b"from device"
        assert ds.open(ts.seal(b"from target")) == b"from target"


def test_winding_state_is_shared_and_never_repeats(world):
    dev = world.new_device()
    seen = {dev.winding.w}
    for _ in range(20):
        world.session(dev)
        assert dev.winding.w == world.record(dev).w            # device and Target agree
        assert len(dev.winding.w) == 32 and dev.winding.w not in seen
        seen.add(dev.winding.w)


def test_session_keys_differ_every_time(world):
    dev = world.new_device()
    a, _ = world.session(dev)
    b, _ = world.session(dev)
    assert a.seal(b"same") != b.seal(b"same")


def test_records_cannot_be_tampered_replayed_reordered_or_reflected(world):
    dev = world.new_device()
    ds, ts = world.session(dev)
    r0, r1 = ds.seal(b"one"), ds.seal(b"two")
    bad = bytearray(r0); bad[-1] ^= 1
    with pytest.raises(ProtocolError):
        ts.open(bytes(bad))                                   # tampered
    ds, ts = world.session(dev)
    r0, r1 = ds.seal(b"one"), ds.seal(b"two")
    with pytest.raises(ProtocolError):
        ts.open(r1)                                           # reordered (skips seq 0)
    ds, ts = world.session(dev)
    r0 = ds.seal(b"one")
    assert ts.open(r0) == b"one"
    with pytest.raises(ProtocolError):
        ts.open(r0)                                           # replayed
    ds, ts = world.session(dev)
    with pytest.raises(ProtocolError):
        ds.open(ds.seal(b"echo"))                             # reflected back at its sender


def test_ledger_logs_every_step_and_chain_verifies(world):
    dev = world.new_device()
    for _ in range(3):
        world.session(dev)
    kinds = [e["kind"] for e in world.target.ledger.events()]
    assert kinds.count("enrolled") == 1 and kinds.count("session") == 3
    assert world.target.ledger.verify_chain()[0]
