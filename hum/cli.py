"""hum — command-line tool for Hum Targets and Sources.

    hum target init DIR [--anchor software|tpm] [--tpm TCTI] [--key-type ed25519|p256]
    hum target token DIR --address HOST:PORT [--suite x25519|p256|pq] [--hours 24] [--label TEXT]
    hum target serve DIR [--host 127.0.0.1] [--port 7300]
    hum target devices DIR
    hum target log DIR [--device ID] [--verify]
    hum target release DIR DEVICE_ID

    hum source enroll DIR BUNDLE [--anchor software|tpm] [--tpm TCTI] [--key-type ed25519|p256]
    hum source send DIR MESSAGE...
    hum source status DIR

    hum tpm check [--tpm TCTI]

TCTI names a TPM 2.0: device:/dev/tpmrm0 (default) or swtpm:host=HOST,port=PORT. The HUM_TPM
environment variable sets it too.
"""
from __future__ import annotations

import argparse
import asyncio
import json
import sys
import time

from . import __version__
from .anchors import ANCHOR_KINDS
from .crypto import KEY_TYPE_NAMES, P256, SUITE_ALIASES, get_suite, verify
from .net import connect, enroll, serve
from .source import Device, Rejected
from .target import Target
from .tpm import Tpm, TpmError
from .wire import ProtocolError

KEY_TYPES = {"ed25519": 1, "p256": 2}


def _when(ts) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(ts)) if ts else "-"


# ------------------------------------------------------------------ target commands
def _key_type(a):
    return KEY_TYPES[a.key_type] if a.key_type else None


def target_init(a):
    t = Target.init(a.dir, _key_type(a), a.anchor, a.tpm)
    print(f"Target created in {a.dir}")
    print(f"  identity key  {KEY_TYPE_NAMES[t.anchor.key_type]}  {t.anchor.public_bytes().hex()}")
    if t.anchor.kind == "tpm":
        print(f"  anchor        TPM 2.0 at {t.anchor.tpm}: target.tpmkey works only with that TPM.")
        print("  Keep ledger.key secret; back it up together with ledger.sqlite.")
    else:
        print("  Keep target.key and ledger.key secret; back them up together with ledger.sqlite.")


def target_token(a):
    t = Target.open(a.dir)
    suite = SUITE_ALIASES[a.suite]
    bundle = t.issue_token(suite, a.hours, a.label, a.address)
    print(bundle)
    print(f"\nOne-time enrollment bundle ({get_suite(suite).name}, valid {a.hours:g} h). It contains a secret:"
          "\ngive it to the device privately, then run on the device:  hum source enroll DIR BUNDLE", file=sys.stderr)


def target_serve(a):
    t = Target.open(a.dir)

    async def echo(device_id, data):
        print(f"{_when(time.time())}  {device_id[:12]}…  {data[:200]!r}")
        return b"received: " + data

    async def main():
        server = await serve(t, echo, a.host, a.port)
        print(f"Hum Target listening on {a.host}:{a.port} (Ctrl+C to stop)")
        async with server:
            await server.serve_forever()

    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass


def target_devices(a):
    t = Target.open(a.dir)
    devs = t.ledger.devices()
    if not devs:
        print("No devices enrolled.")
        return
    print(f"{'DEVICE':34} {'STATUS':12} {'WINDING':>7}  {'KEY':8} {'SUITE':6} LAST SEEN")
    for d in devs:
        print(f"{d.id:34} {d.status:12} {d.k:>7}  {KEY_TYPE_NAMES[d.key_type]:8} {d.suite:<6} {_when(d.last_seen)}"
              + (f"\n{'':34} {d.note}" if d.note else ""))


def target_log(a):
    t = Target.open(a.dir)
    if a.verify:
        ok, n, bad = t.ledger.verify_chain()
        print(f"Event chain {'intact' if ok else 'BROKEN at event ' + str(bad)}: {n} events, head {t.ledger.head()[:16]}…")
        sys.exit(0 if ok else 1)
    for e in t.ledger.events(a.device, a.limit):
        print(f"{e['seq']:>5}  {_when(e['ts'])}  {(e['device'] or '-')[:12]:12}  {e['kind']:28} {json.dumps(e['detail'])}")


def target_release(a):
    Target.open(a.dir).release(a.device_id, a.reason)
    print(f"Released {a.device_id}. It must enroll again with a new token.")


# ------------------------------------------------------------------ source commands
def source_enroll(a):
    dev, token = Device.create(a.dir, a.bundle, _key_type(a), a.anchor, a.tpm)

    async def main():
        ch = await enroll(dev, token)
        await ch.close()

    asyncio.run(main())
    print(f"Enrolled device {dev.id} with {dev.state['target']['address']}.")
    if dev.anchor.kind == "tpm":
        print(f"Its identity key is inside the TPM at {dev.anchor.tpm} and cannot be copied.")


def source_send(a):
    dev = Device.load(a.dir)

    async def main():
        ch = await connect(dev)
        await ch.send(" ".join(a.message).encode())
        reply = await ch.recv(30)
        await ch.close()
        return ch.winding_count, reply

    k, reply = asyncio.run(main())
    print(f"winding {k}: {reply.decode(errors='replace') if reply is not None else '(no reply)'}")


def source_status(a):
    print(json.dumps(Device.load(a.dir).describe(), indent=2))


# ------------------------------------------------------------------ tpm commands
def tpm_check(a):
    """Reach the TPM, make a throwaway identity key, sign with it and check the signature."""
    from .anchors import TpmAnchor
    with Tpm(a.tpm) as t:
        info = t.describe()
    print(f"TPM {info['family']} (revision {info['revision']:g}) at {info['interface']}")
    print(f"  manufacturer  {info['manufacturer']}  {info['vendor']}  firmware {info['firmware']}")
    anchor = TpmAnchor.generate(a.tpm)
    ok = verify(P256, anchor.public_bytes(), anchor.sign(b"hum tpm check"), b"hum tpm check")
    print(f"  identity key  created inside the TPM and signed: {'OK' if ok else 'FAILED'}")
    if not ok:
        sys.exit(1)


def _anchor_args(c):
    c.add_argument("--anchor", choices=ANCHOR_KINDS, default="software",
                   help="where the identity key lives (tpm: a TPM 2.0, key type p256)")
    c.add_argument("--tpm", help="which TPM: device:/dev/tpmrm0 (default) or swtpm:host=HOST,port=PORT")
    c.add_argument("--key-type", choices=KEY_TYPES, help="ed25519 (software default) or p256")


def main(argv=None):
    p = argparse.ArgumentParser(prog="hum", description="Hum: identity and trust for headless networks.")
    p.add_argument("--version", action="version", version=f"hum {__version__}")
    sub = p.add_subparsers(dest="role", required=True)

    t = sub.add_parser("target", help="run and manage a Target").add_subparsers(dest="cmd", required=True)
    c = t.add_parser("init", help="create a Target")
    c.add_argument("dir"); _anchor_args(c); c.set_defaults(fn=target_init)
    c = t.add_parser("token", help="issue a one-time enrollment bundle")
    c.add_argument("dir"); c.add_argument("--address", required=True, help="HOST:PORT devices will connect to")
    c.add_argument("--suite", choices=SUITE_ALIASES, default="x25519"); c.add_argument("--hours", type=float, default=24)
    c.add_argument("--label", default=""); c.set_defaults(fn=target_token)
    c = t.add_parser("serve", help="accept devices (echo service)")
    c.add_argument("dir"); c.add_argument("--host", default="127.0.0.1"); c.add_argument("--port", type=int, default=7300)
    c.set_defaults(fn=target_serve)
    c = t.add_parser("devices", help="list enrolled devices"); c.add_argument("dir"); c.set_defaults(fn=target_devices)
    c = t.add_parser("log", help="show or verify the event log")
    c.add_argument("dir"); c.add_argument("--device"); c.add_argument("--limit", type=int, default=50)
    c.add_argument("--verify", action="store_true"); c.set_defaults(fn=target_log)
    c = t.add_parser("release", help="clear a quarantined device so it can enroll again")
    c.add_argument("dir"); c.add_argument("device_id"); c.add_argument("--reason", default=""); c.set_defaults(fn=target_release)

    s = sub.add_parser("source", help="enroll and run a device").add_subparsers(dest="cmd", required=True)
    c = s.add_parser("enroll", help="enroll with a bundle from the Target")
    c.add_argument("dir"); c.add_argument("bundle"); _anchor_args(c); c.set_defaults(fn=source_enroll)
    c = s.add_parser("send", help="authenticate and send a message")
    c.add_argument("dir"); c.add_argument("message", nargs="+"); c.set_defaults(fn=source_send)
    c = s.add_parser("status", help="show this device"); c.add_argument("dir"); c.set_defaults(fn=source_status)

    s = sub.add_parser("tpm", help="check a TPM 2.0 for use as an anchor").add_subparsers(dest="cmd", required=True)
    c = s.add_parser("check", help="reach the TPM and test signing with a key inside it")
    c.add_argument("--tpm", help="device:/dev/tpmrm0 (default) or swtpm:host=HOST,port=PORT"); c.set_defaults(fn=tpm_check)

    a = p.parse_args(argv)
    try:
        a.fn(a)
    except (Rejected, ProtocolError, TpmError, FileExistsError, FileNotFoundError, ValueError, KeyError,
            OSError) as e:
        print(f"hum: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
