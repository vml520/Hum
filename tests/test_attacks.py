"""Attacks the protocol must stop, and failures it must survive."""
import os

import pytest

from conftest import World, run
from hum import Target
from hum.ledger import ACTIVE, QUARANTINED
from hum.source import Device, Rejected
from hum.wire import Msg, ProtocolError, decode, encode


def flip(i):
    def f(m):
        b = bytearray(m)
        b[i % len(b)] ^= 0x40
        return bytes(b)
    return f


# ------------------------------------------------------------------ replay
def test_recorded_handshake_cannot_be_replayed(world):
    dev = world.new_device()
    captured = {}
    world.session(dev, m1=lambda m: captured.setdefault("m1", m), m3=lambda m: captured.setdefault("m3", m))
    k = world.record(dev).k
    hs = world.target.handshake("6.6.6.6")
    hs.receive(captured["m1"])                       # the Target answers with a fresh challenge...
    reply, session = hs.receive(captured["m3"])     # ...which the old proof doesn't match
    assert session is None and decode(reply)[0] == Msg.REJECT
    assert world.record(dev).k == k and world.record(dev).status == ACTIVE
    world.session(dev)                                 # the real device is unaffected


# ------------------------------------------------------------------ man in the middle
def test_substituted_key_share_toward_target_is_detected(world):
    dev = world.new_device()
    other = World(world.tmp / "elsewhere").new_device()   # any valid share of the right type

    def swap_share(m):
        _, f = decode(m)
        f["eph"] = decode(other.session_handshake().hello())[1]["eph"]
        return encode(Msg.HELLO, **f)
    with pytest.raises(ProtocolError, match="signature is wrong"):
        world.session(dev, m1=swap_share)
    assert world.record(dev).k == 0


def test_substituted_key_share_toward_device_is_detected(world):
    dev = world.new_device()

    def swap_share(m):
        _, f = decode(m)
        f["eph"] = bytes(32 - 1) + b"\x09"       # X25519 base point: a valid share, not the Target's
        return encode(Msg.CHALLENGE, **f)
    with pytest.raises(ProtocolError):
        world.session(dev, m2=swap_share)
    assert world.record(dev).k == 0


def test_impostor_target_is_refused_before_device_proves_anything(world, tmp_path):
    dev = world.new_device()
    impostor = Target.init(tmp_path / "impostor")
    hs = dev.session_handshake()
    hello = hs.hello()
    # the impostor has no record of the device, so fake its challenge with its own key
    from hum.crypto import kx_respond, sig_input, Transcript
    t = Transcript(b"session"); t.absorb(hello)
    share, _ = kx_respond(1, decode(hello)[1]["eph"])
    nonce = os.urandom(32)
    th = t.peek(encode(Msg.CHALLENGE, eph=share, nonce=nonce, sig=b""))
    forged = encode(Msg.CHALLENGE, eph=share, nonce=nonce, sig=impostor.anchor.sign(sig_input(b"target challenge", th)))
    with pytest.raises(ProtocolError, match="signature is wrong"):
        hs.on_challenge(forged)


def test_device_without_the_key_is_refused_and_not_quarantined(world, tmp_path):
    victim = world.new_device()
    attacker = world.new_device()                     # a real device, but not the victim
    attacker.state["device_id"] = victim.id          # claim the victim's identity
    attacker._save()
    with pytest.raises(Rejected):
        world.session(attacker)
    assert world.record(victim).status == ACTIVE      # can't get the victim quarantined either


# ------------------------------------------------------------------ clones and forks
def test_clone_detected_when_original_returns(world):
    dev = world.new_device()
    world.session(dev)
    clone = world.clone(dev, "clone")
    world.session(clone)                               # the copy gets in once...
    world.session(clone)                               # ...and keeps going while the original is away
    with pytest.raises(Rejected):
        world.session(dev)                             # the original returns: two histories = fork
    rec = world.record(dev)
    assert rec.status == QUARANTINED and "fork" in rec.note
    with pytest.raises(Rejected):
        world.session(clone)                           # and now nobody gets in
    assert any(e["kind"] == "fork detected" for e in world.target.ledger.events())


def test_clone_detected_when_clone_shows_up_later(world):
    dev = world.new_device()
    clone = world.clone(dev, "clone")
    for _ in range(3):
        world.session(dev)
    with pytest.raises(Rejected):
        world.session(clone)                           # stale history
    assert world.record(dev).status == QUARANTINED


def test_clone_using_an_already_used_state_is_caught_at_once(world):
    dev = world.new_device()
    clone = world.clone(dev, "clone")
    world.session(dev)        # ledger: k1, previous k0
    with pytest.raises(Rejected):
        world.session(clone)  # presents k0 but never tried from it before: someone else advanced
    assert world.record(dev).status == QUARANTINED


def test_original_returning_after_the_clone_is_caught_at_once(world):
    dev = world.new_device()
    clone = world.clone(dev, "clone")
    world.session(clone)      # the clone advances first
    with pytest.raises(Rejected):
        world.session(dev)    # the original presents the old state without having tried: fork
    assert world.record(dev).status == QUARANTINED


def test_clone_that_lies_about_a_retry_is_caught_when_the_original_returns(world):
    dev = world.new_device()
    clone = world.clone(dev, "clone")
    world.session(dev)
    clone.state["winding"]["pending"] = True      # pretends its last attempt was lost
    clone._save()
    world.session(clone)                            # accepted once as a recovery...
    with pytest.raises(Rejected):
        world.session(dev)                          # ...until the original's history no longer fits
    assert world.record(dev).status == QUARANTINED


def test_retry_flag_cannot_be_set_or_cleared_in_flight(world):
    dev = world.new_device()
    world.session(dev)

    def toggle(m):
        _, f = decode(m)
        f["flags"] ^= 1
        return encode(Msg.PROOF, **f)
    with pytest.raises(Rejected):
        world.session(dev, m3=toggle)               # breaks the device signature: refused, no fork
    assert world.record(dev).status == ACTIVE


def test_restoring_an_old_backup_counts_as_a_fork(world):
    dev = world.new_device()
    backup = world.clone(dev, "backup")
    world.session(dev); world.session(dev)
    with pytest.raises(Rejected):
        world.session(backup)
    assert world.record(dev).status == QUARANTINED


def test_release_and_reenroll_after_quarantine(world):
    dev = world.new_device()
    clone = world.clone(dev, "clone")
    world.session(dev); world.session(dev)
    with pytest.raises(Rejected):
        world.session(clone)
    world.target.release(dev.id, "replaced compromised unit")
    bundle = world.target.issue_token(1, 1, "again", "127.0.0.1:7300")
    from hum.source import parse_bundle
    b = parse_bundle(bundle)
    run(dev.enroll_handshake({"token_id": b["token_id"], "token": b["token"]}), world.target.handshake("x"))
    assert world.record(dev).status == ACTIVE and dev.winding.k == 0
    world.session(dev)


# ------------------------------------------------------------------ lost messages and crashes
def test_lost_acknowledgment_recovers(world):
    dev = world.new_device()
    world.session(dev)
    with pytest.raises(ProtocolError):
        world.session(dev, m4=lambda m: m[:-1])        # ACK damaged in transit: device keeps k1
    assert dev.winding.k == 1 and world.record(dev).k == 2
    ds, ts = world.session(dev)                        # proves the previous state once more
    assert ds.k == ts.k == 2 and world.record(dev).status == ACTIVE
    world.session(dev)
    assert dev.winding.k == world.record(dev).k == 3


def test_repeated_lost_acknowledgments_still_recover(world):
    dev = world.new_device()
    for _ in range(3):
        with pytest.raises(ProtocolError):
            world.session(dev, m4=flip(-3))
    world.session(dev)
    assert dev.winding.k == world.record(dev).k


def test_crash_before_saving_recovers(world, monkeypatch):
    dev = world.new_device()
    world.session(dev)
    monkeypatch.setattr(Device, "commit", lambda self, k, w: (_ for _ in ()).throw(OSError("disk full")))
    with pytest.raises(OSError):
        world.session(dev)
    monkeypatch.undo()
    dev = Device.load(dev.dir)
    world.session(dev)
    assert dev.winding.k == world.record(dev).k


def test_device_runs_one_handshake_at_a_time(world):
    """Two overlapping handshakes from one device would race to save the winding and could
    make the genuine device look like a fork; the second is refused up front instead."""
    from hum.source import DeviceBusy
    dev = world.new_device()
    first = dev.session_handshake()
    first.hello()
    with pytest.raises(DeviceBusy):
        dev.session_handshake().hello()
    first.abort()
    world.session(dev)                                 # free again once the first is over
    assert world.record(dev).status == ACTIVE


# ------------------------------------------------------------------ tampering
@pytest.mark.parametrize("which", ["m1", "m2", "m3", "m4"])
def test_any_altered_byte_fails_safely(tmp_path, which):
    w = World(tmp_path)
    dev = w.new_device()
    length = None

    def measure(m):
        nonlocal length
        length = len(m)
        return m
    w.session(dev, **{which: measure})
    for i in range(0, length, max(1, length // 23)):
        before = w.record(dev).k
        try:
            ds, ts = w.session(dev, **{which: flip(i)})
        except (ProtocolError, Rejected):
            pass
        else:
            assert ts.open(ds.seal(b"x")) == b"x"    # if it got through, it must be a working session
        assert w.record(dev).status == ACTIVE          # tampering never quarantines a device
        assert w.record(dev).k in (before, before + 1)
        w.clock.t += 400                                # past any rate-limit cooldown
    w.session(dev)


def test_suite_cannot_be_changed_after_enrollment(world):
    dev = world.new_device()
    dev.state["suite"] = 2
    dev._save()
    with pytest.raises(Rejected):
        world.session(dev)


def test_network_attacker_cannot_get_a_device_quarantined(world):
    """Regression: the device signature covers the winding MAC, so altering the MAC (or the
    count) in flight is just a refused attempt, never a 'fork'."""
    dev = world.new_device()
    world.session(dev)

    def bad_mac(m):
        _, f = decode(m)
        f["mac"] = bytes(32)
        return encode(Msg.PROOF, **f)

    def bad_k(m):
        _, f = decode(m)
        f["k"] += 1
        return encode(Msg.PROOF, **f)
    for hook in (bad_mac, bad_k):
        with pytest.raises(Rejected):
            world.session(dev, m3=hook)
        assert world.record(dev).status == ACTIVE
    world.session(dev)


# ------------------------------------------------------------------ rate limiting
def test_rate_limit_blocks_the_attacker_not_the_victim(world):
    victim = world.new_device()
    attacker = world.new_device()
    attacker.state["device_id"] = victim.id
    attacker._save()
    codes = []
    for _ in range(12):
        try:
            world.session(attacker, peer="6.6.6.6")
        except Rejected as e:
            codes.append(e.code)
    assert codes[:10] == [2] * 10 and codes[10:] == [1, 1]   # denied, then "try later"
    world.session(victim, peer="10.9.9.9")                      # the real device is not locked out
    with pytest.raises(Rejected) as e:
        world.session(victim, peer="6.6.6.6")                   # the attacker's address is
    assert e.value.code == 1
    world.clock.t += 301
    world.session(victim, peer="6.6.6.6")                       # and the block expires
