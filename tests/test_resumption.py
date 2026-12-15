"""Sign-off and resumption: a signed Checkpoint Token at the end of a session lets the next
connection skip the device's signature, without weakening anything else."""
import os

import pytest

from conftest import World
from hum import Device, ResumeDeclined
from hum.crypto import kx_start
from hum.ledger import ACTIVE, QUARANTINED
from hum.source import Rejected
from hum.wire import Msg, ProtocolError, decode, encode


def kinds(w, dev):
    return [e["kind"] for e in w.target.ledger.events(dev.id, 1000)]


def no_device_signatures(monkeypatch, dev):
    def refuse(msg):
        raise AssertionError("the device signed during a resumption")
    monkeypatch.setattr(dev.anchor, "sign", refuse)


@pytest.mark.parametrize("suite", [1, 2, 3])
def test_sign_off_then_resume_without_a_device_signature(tmp_path, monkeypatch, suite):
    w = World(tmp_path, suite=suite)
    dev = w.new_device()
    cp = w.sign_off(dev, w.session(dev))
    assert cp["k"] == 1 and dev.checkpoint["ticket"] == cp["ticket"]
    assert w.target.ledger.get_checkpoint(dev.id)["k"] == 1 and "signed off" in kinds(w, dev)

    no_device_signatures(monkeypatch, dev)
    ds, ts = w.resume(dev)
    assert ds.resumed and ts.resumed and ds.k == ts.k == 2 == w.record(dev).k
    assert ts.open(ds.seal(b"reading 21.4")) == b"reading 21.4"
    assert ds.open(ts.seal(b"ok")) == b"ok"
    assert kinds(w, dev)[-1] == "resumed"
    assert dev.checkpoint is None and w.target.ledger.get_checkpoint(dev.id) is None   # used up

    w.sign_off(dev, (ds, ts))                       # resumed sessions can sign off again
    w.resume(dev)
    assert w.record(dev).k == dev.winding.k == 3


def test_resumed_sessions_have_fresh_keys_and_turn_the_winding(world):
    dev = world.new_device()
    world.sign_off(dev, world.session(dev))
    w_before = world.record(dev).w
    ds, ts = world.resume(dev)
    assert world.record(dev).w != w_before and dev.winding.w == world.record(dev).w
    world.sign_off(dev, (ds, ts))
    ds2, ts2 = world.resume(dev)
    assert ds2.seal(b"x") != ds.seal(b"x")


def test_a_checkpoint_works_once(world):
    dev = world.new_device()
    world.sign_off(dev, world.session(dev))
    saved = dict(dev.state["checkpoint"])
    world.resume(dev)
    dev.state["checkpoint"] = saved                  # try the same token again
    dev._save()
    with pytest.raises(ResumeDeclined):
        world.resume(dev)
    assert dev.checkpoint is None                    # the device drops a declined token
    world.session(dev)                               # and simply authenticates in full
    assert world.record(dev).status == ACTIVE and world.record(dev).k == dev.winding.k == 3


def test_any_other_session_revokes_the_checkpoint(world):
    dev = world.new_device()
    world.sign_off(dev, world.session(dev))
    saved = dict(dev.state["checkpoint"])
    world.session(dev)                               # a full session moves the winding on
    assert dev.checkpoint is None and world.target.ledger.get_checkpoint(dev.id) is None
    dev.state["checkpoint"] = saved
    dev._save()
    with pytest.raises(ResumeDeclined):
        world.resume(dev)


def test_checkpoints_expire(world):
    dev = world.new_device()
    world.sign_off(dev, world.session(dev))
    real_now = world.target.now
    world.target.now = lambda: real_now() + world.target.policy.checkpoint_lifetime + 1
    with pytest.raises(ResumeDeclined):
        world.resume(dev)
    world.session(dev)
    assert world.record(dev).status == ACTIVE


def test_an_overtaken_session_cannot_sign_off(world):
    dev = world.new_device()
    first = world.session(dev)
    world.session(dev)                               # a later session for the same device
    assert world.sign_off(dev, first) is None and dev.checkpoint is None


def test_a_forged_or_misplaced_checkpoint_is_refused(world):
    dev = world.new_device()
    first = world.session(dev)
    msg = world.target.checkpoint(first[1])
    for i in range(5, len(msg), 7):                  # any altered byte
        bad = bytearray(msg)
        bad[i] ^= 0x01
        with pytest.raises(ProtocolError):
            dev.accept_checkpoint(first[0], bytes(bad))
    second = world.session(dev)
    with pytest.raises(ProtocolError):
        dev.accept_checkpoint(second[0], msg)        # tied to the session it was issued in
    assert dev.checkpoint is None


def test_lost_acknowledgment_during_resumption_recovers(world):
    dev = world.new_device()
    world.sign_off(dev, world.session(dev))
    with pytest.raises(ProtocolError):
        world.resume(dev, m4=lambda m: m[:-1])       # the Target advanced; the device didn't hear
    assert dev.winding.k == 1 and world.record(dev).k == 2
    with pytest.raises(ResumeDeclined):              # the token was used up by that attempt
        world.resume(dev)
    world.session(dev)                               # full session with RETRY: recovered
    assert world.record(dev).status == ACTIVE and dev.winding.k == world.record(dev).k == 2
    assert "session (recovered unacknowledged state)" in kinds(world, dev)


def test_altered_binder_or_winding_proof_never_quarantines(world):
    dev = world.new_device()
    world.sign_off(dev, world.session(dev))
    for offset in (-40, -1):                         # inside the binder, inside the winding MAC
        def alter(m, offset=offset):
            b = bytearray(m)
            b[offset] ^= 0x01
            return bytes(b)
        with pytest.raises(Rejected):
            world.resume(dev, m3=alter)
        assert world.record(dev).status == ACTIVE and world.record(dev).k == 1
    world.resume(dev)                                # the untouched token still works
    assert world.record(dev).k == 2


@pytest.mark.parametrize("which", ["m1", "m2", "m3", "m4"])
def test_any_altered_byte_in_a_resumption_fails_safely(tmp_path, which):
    w = World(tmp_path)
    dev = w.new_device()
    w.sign_off(dev, w.session(dev))
    length = None

    def measure(m):
        nonlocal length
        length = len(m)
        return m
    w.sign_off(dev, w.resume(dev, **{which: measure}))
    for i in range(0, length, max(1, length // 23)):
        if not dev.checkpoint:
            w.sign_off(dev, w.session(dev))
        before = w.record(dev).k
        try:
            ds, ts = w.resume(dev, **{which: _flip(i)})
        except (ProtocolError, Rejected):
            pass
        else:
            assert ts.open(ds.seal(b"x")) == b"x"
        assert w.record(dev).status == ACTIVE
        assert w.record(dev).k in (before, before + 1)
        w.clock.t += 400
    w.session(dev)
    assert w.record(dev).status == ACTIVE and w.record(dev).k == dev.winding.k


def _flip(i):
    def f(m):
        b = bytearray(m)
        b[i % len(b)] ^= 0x40
        return bytes(b)
    return f


def test_a_clone_with_a_copied_checkpoint_is_still_caught(world):
    """With a software anchor the checkpoint sits beside the key, so a copy has both. Resuming
    changes nothing about clone detection: the histories split and the fork shows."""
    dev = world.new_device()
    world.sign_off(dev, world.session(dev))
    clone = world.clone(dev, "clone")
    assert clone.checkpoint is not None
    world.resume(clone)                              # the copy uses the token first
    with pytest.raises(ResumeDeclined):
        world.resume(dev)
    with pytest.raises(Rejected):
        world.session(dev)                           # the original's history no longer matches
    assert world.record(dev).status == QUARANTINED


def test_a_clone_resuming_after_the_original_is_caught(world):
    dev = world.new_device()
    world.sign_off(dev, world.session(dev))
    clone = world.clone(dev, "clone")
    world.resume(dev)
    with pytest.raises(ResumeDeclined):
        world.resume(clone)
    with pytest.raises(Rejected):
        world.session(clone)
    assert world.record(dev).status == QUARANTINED
    assert world.target.ledger.get_checkpoint(dev.id) is None


def test_two_holders_of_one_checkpoint_racing_to_resume(world):
    """The original and a copy resume at once, message by message. The Target's transaction lets
    exactly one use the token; the copy's history still shows as a fork (§5.9)."""
    dev = world.new_device()
    world.sign_off(dev, world.session(dev))
    clone = world.clone(dev, "clone")
    k = world.record(dev).k
    hs = [dev.resume_handshake(), clone.resume_handshake()]
    ths = [world.target.handshake("10.0.0.1"), world.target.handshake("10.0.0.2")]
    challenges = [t.receive(h.hello())[0] for h, t in zip(hs, ths)]     # both pass RESUME: the token is there
    proofs = [h.on_challenge(c) for h, c in zip(hs, challenges)]
    replies = [t.receive(p) for t, p in zip(ths, proofs)]
    assert [decode(r)[0] for r, _ in replies] == [Msg.ACK, Msg.REJECT] and replies[1][1] is None
    hs[0].on_ack(replies[0][0])
    with pytest.raises(Rejected):
        hs[1].on_ack(replies[1][0])
    for h in hs:
        h.abort()
    assert kinds(world, dev).count("resumed") == 1 and world.record(dev).k == dev.winding.k == k + 1
    assert world.target.ledger.get_checkpoint(dev.id) is None
    world.session(clone)                     # accepted once, as a lost acknowledgment would be
    with pytest.raises(Rejected):
        world.session(dev)                   # then the two histories meet
    assert world.record(dev).status == QUARANTINED


def test_release_and_quarantine_revoke_checkpoints(world):
    dev = world.new_device()
    world.sign_off(dev, world.session(dev))
    world.target.release(dev.id, "decommissioned")
    with pytest.raises(ResumeDeclined):
        world.resume(dev)


def test_guessing_tickets_only_slows_the_guesser(world):
    dev = world.new_device()
    world.sign_off(dev, world.session(dev))
    for _ in range(world.target.policy.max_failures + 2):
        _, share = kx_start(1)
        hello = encode(Msg.RESUME, suite=1, device_id=bytes.fromhex(dev.id), ticket=os.urandom(16),
                       eph=share, nonce=os.urandom(32))
        reply, _ = world.target.handshake("6.6.6.6").receive(hello)
        assert decode(reply)[0] == Msg.REJECT
    assert world.target.limiter.blocked("6.6.6.6")
    world.resume(dev, peer="10.0.0.9")               # the real device is unaffected
    assert world.record(dev).status == ACTIVE


def test_resumption_cannot_change_the_suite(world):
    dev = world.new_device()
    world.sign_off(dev, world.session(dev))
    dev.state["suite"] = 2
    dev._save()
    with pytest.raises(ResumeDeclined):
        world.resume(dev)


def test_checkpoint_survives_a_restart_with_a_software_anchor(world):
    dev = world.new_device()
    world.sign_off(dev, world.session(dev))
    again = Device.load(dev.dir)
    assert again.checkpoint == dev.checkpoint
    world.resume(again)
    assert world.record(dev).k == 2


def test_two_processes_for_one_device_never_send_a_stale_history(world):
    """Two Device objects for one directory stand in for two processes (say, a daemon and the
    CLI). Each handshake re-reads the saved state, so neither acts on a stale winding."""
    dev = world.new_device()
    other = Device.load(dev.dir)
    world.sign_off(dev, world.session(dev))          # k=1, with a checkpoint
    world.session(other)                             # the other process: k=2; the checkpoint is gone
    with pytest.raises(ResumeDeclined):
        world.resume(dev)                            # dev's memory still held the token
    world.session(dev)                               # and its full session uses k=2, not a stale k=1
    assert world.record(dev).status == ACTIVE and world.record(dev).k == 3
