"""Shared helpers: build a Target and an enrolled Device, and run handshakes in memory so
tests can read, drop, replay or alter any message in between."""
import shutil

import pytest

from hum import Device, Target


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t


def run(dev_hs, tgt_hs, *, m1=None, m2=None, m3=None, m4=None):
    """Run one handshake. Each m* hook may replace a message in flight (return new bytes).
    Returns the device-side Session, or raises whatever the device raises."""
    try:
        a = dev_hs.hello()
        a = m1(a) if m1 else a
        b, _ = tgt_hs.receive(a)
        b = m2(b) if m2 else b
        c = dev_hs.on_challenge(b)
        c = m3(c) if m3 else c
        d, tsess = tgt_hs.receive(c)
        d = m4(d) if m4 else d
        dsess = dev_hs.on_ack(d)
        return dsess, tsess
    finally:
        dev_hs.abort()          # like a dropped connection: always frees the device


class World:
    def __init__(self, tmp, suite=1, key_type=1):
        self.tmp = tmp
        self.clock = Clock()
        self.target = Target.init(tmp / "target", key_type=key_type)
        self.target.clock = self.target.limiter.clock = self.clock
        self.suite = suite
        self.n = 0

    def new_device(self, key_type=1, suite=None, enroll=True):
        self.n += 1
        bundle = self.target.issue_token(suite or self.suite, 1, f"dev{self.n}", "127.0.0.1:7300")
        dev, token = Device.create(self.tmp / f"dev{self.n}", bundle, key_type=key_type)
        dev.token = token
        if enroll:
            run(dev.enroll_handshake(token), self.target.handshake("10.0.0.%d" % self.n))
        return dev

    def session(self, dev, peer="10.0.0.1", **hooks):
        return run(dev.session_handshake(), self.target.handshake(peer), **hooks)

    def sign_off(self, dev, sessions):
        """Sign-off at the end of a session: the Target issues a Checkpoint Token and the device
        keeps it. Returns the device's checkpoint, or None if the Target issued none."""
        device_session, target_session = sessions
        msg = self.target.checkpoint(target_session)
        return dev.accept_checkpoint(device_session, msg) if msg else None

    def resume(self, dev, peer="10.0.0.1", **hooks):
        return run(dev.resume_handshake(), self.target.handshake(peer), **hooks)

    def clone(self, dev, name):
        shutil.copytree(dev.dir, self.tmp / name)
        return Device.load(self.tmp / name)

    def record(self, dev):
        return self.target.ledger.get_device(dev.id)


@pytest.fixture
def world(tmp_path):
    return World(tmp_path)
