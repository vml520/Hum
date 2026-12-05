"""Enrollment rules, the ledger, and strict message parsing."""
import base64
import json
import os
import sqlite3

import pytest

from conftest import run
from hum.ledger import QUARANTINED
from hum.source import Device, Rejected, parse_bundle
from hum.target import BUNDLE_PREFIX, Target
from hum.wire import Msg, ProtocolError, decode, encode


def bundle_with(bundle, **changes):
    raw = bundle[len(BUNDLE_PREFIX):]
    b = json.loads(base64.urlsafe_b64decode(raw + "=" * (-len(raw) % 4)))
    b.update(changes)
    return BUNDLE_PREFIX + base64.urlsafe_b64encode(json.dumps(b).encode()).decode().rstrip("=")


def test_token_is_single_use(world):
    bundle = world.target.issue_token(1, 1, "one", "h:1")
    a, ta = Device.create(world.tmp / "a", bundle)
    b, tb = Device.create(world.tmp / "b", bundle)
    run(a.enroll_handshake(ta), world.target.handshake("p"))
    with pytest.raises(Rejected):
        run(b.enroll_handshake(tb), world.target.handshake("p"))


def test_wrong_token_secret_is_refused(world):
    bundle = bundle_with(world.target.issue_token(1, 1, "one", "h:1"), token=base64.b64encode(os.urandom(32)).decode())
    d, tok = Device.create(world.tmp / "d", bundle)
    with pytest.raises(Rejected):
        run(d.enroll_handshake(tok), world.target.handshake("p"))


def test_expired_token_is_refused(world):
    bundle = world.target.issue_token(1, -1, "old", "h:1")
    d, tok = Device.create(world.tmp / "d", bundle)
    with pytest.raises(Rejected):
        run(d.enroll_handshake(tok), world.target.handshake("p"))


def test_bundle_pointing_at_another_target_is_refused_by_the_device(world, tmp_path):
    other = Target.init(tmp_path / "other")
    bundle = bundle_with(world.target.issue_token(1, 1, "x", "h:1"),
                         target_pub=base64.b64encode(other.anchor.public_bytes()).decode())
    d, tok = Device.create(world.tmp / "d", bundle)
    with pytest.raises(ProtocolError):
        run(d.enroll_handshake(tok), world.target.handshake("p"))


def test_enrollment_retry_after_lost_ack(world):
    bundle = world.target.issue_token(1, 1, "x", "h:1")
    d, tok = Device.create(world.tmp / "d", bundle)
    with pytest.raises(ProtocolError):
        run(d.enroll_handshake(tok), world.target.handshake("p"), m4=lambda m: m[:-2])
    assert d.winding is None
    run(d.enroll_handshake(tok), world.target.handshake("p"))     # same token, same device: allowed
    run(d.session_handshake(), world.target.handshake("p"))
    with pytest.raises(Rejected):                         # but never again once the device is in use
        run(d.enroll_handshake(tok), world.target.handshake("p"))


def test_quarantined_device_cannot_simply_reenroll(world):
    dev = world.new_device()
    clone = world.clone(dev, "c")
    world.session(dev); world.session(dev)
    with pytest.raises(Rejected):
        world.session(clone)
    b = parse_bundle(world.target.issue_token(1, 1, "x", "h:1"))
    with pytest.raises(Rejected):
        run(dev.enroll_handshake({"token_id": b["token_id"], "token": b["token"]}), world.target.handshake("p"))
    assert world.record(dev).status == QUARANTINED


def test_secrets_are_encrypted_at_rest(world):
    dev = world.new_device()
    world.session(dev)
    raw = (world.tmp / "target" / "ledger.sqlite").read_bytes()
    for name in ("ledger.sqlite-wal",):
        p = world.tmp / "target" / name
        if p.exists():
            raw += p.read_bytes()
    assert dev.winding.w not in raw and world.record(dev).w == dev.winding.w


def test_event_chain_detects_edits(world):
    dev = world.new_device()
    world.session(dev)
    assert world.target.ledger.verify_chain()[0]
    db = sqlite3.connect(str(world.tmp / "target" / "ledger.sqlite"))
    db.execute("UPDATE events SET detail='{\"k\":99}' WHERE kind='session'")
    db.commit()
    ok, n, bad = world.target.ledger.verify_chain()
    assert not ok and bad is not None


def test_parser_is_strict():
    good = encode(Msg.ACK, k=3, sig=b"s")
    assert decode(good) == (Msg.ACK, {"k": 3, "sig": b"s"})
    for bad in (good + b"\x00", good[:-1], b"XUM" + good[3:], good[:3] + b"\x02" + good[4:],
                good[:4] + b"\x63" + good[5:], b"", b"HUM"):
        with pytest.raises(ProtocolError):
            decode(bad)
    with pytest.raises(ProtocolError):
        decode(good, Msg.PROOF)


def test_random_bytes_never_crash_the_target(world):
    import random
    rnd = random.Random(7)
    for _ in range(400):
        n = rnd.randrange(0, 300)
        blob = bytes(rnd.randrange(256) for _ in range(n))
        if rnd.random() < 0.6:
            blob = b"HUM\x01" + bytes([rnd.randrange(1, 9)]) + blob
        hs = world.target.handshake("fuzz")
        try:
            hs.receive(blob)
        except ProtocolError:
            pass
