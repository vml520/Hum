"""The `hum` command. `hum --help` lists the commands; README.md walks through them."""
from __future__ import annotations

import argparse
import asyncio
import base64
import json
import logging
import sys
import time

from . import __version__, merkle
from .anchors import ANCHOR_KINDS, TpmAnchor
from .crypto import KEY_TYPE_NAMES, KEY_TYPES, P256, SUITE_ALIASES, get_suite, verify
from .ledger import ACTIVE, EVERY_SERVICE, event_leaf
from .net import connect, enroll, serve
from .source import Device, Rejected
from .target import Target
from .tpm import Tpm, TpmError
from .tunnel import TUNNEL_IDLE_TIMEOUT, Tunnel, parse_forwards, parse_listens, serve_tunnels
from .wire import ProtocolError

LOOPBACK = ("127.0.0.1", "::1", "localhost")
TPM_HELP = "which TPM: device:/dev/tpmrm0 (default), swtpm:host=HOST,port=PORT or swtpm:path=SOCKET"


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
    bundle = t.issue_token(suite, a.hours, a.label, a.address, a.service or [])
    print(bundle)
    print(f"\nOne-time enrollment bundle ({get_suite(suite).name}, valid {a.hours:g} h, tunnel services: "
          f"{_services_text(a.service or [])}). It contains a secret:"
          "\ngive it to the device privately, then run on the device:  hum source enroll DIR BUNDLE", file=sys.stderr)


def _services_text(names) -> str:
    if EVERY_SERVICE in names:
        return "every service"
    return ", ".join(n or "(default)" for n in sorted(names)) or "none"


def _log_to_stdout():
    logging.basicConfig(stream=sys.stdout, level=logging.INFO, format="%(asctime)s  %(message)s",
                        datefmt="%Y-%m-%d %H:%M:%S")


def target_serve(a):
    t = Target.open(a.dir)

    async def echo(device_id, data):
        print(f"{_when(time.time())}  {device_id[:12]}…  {data[:200]!r}", flush=True)
        return b"received: " + data

    async def main():
        if a.forward:
            forwards = parse_forwards(a.forward)
            _log_to_stdout()
            server = await serve_tunnels(t, forwards, a.host, a.port, proxy_protocol=a.proxy_protocol,
                                         idle_timeout=a.idle_timeout)
            routes = ", ".join(f"{name or '(default)'} -> {h}:{p}" for name, (h, p) in forwards.items())
            print(f"Hum Target listening on {a.host}:{a.port}, forwarding {routes}"
                  f"{' with PROXY protocol v2' if a.proxy_protocol else ''} (Ctrl+C to stop)", flush=True)
        else:
            server = await serve(t, echo, a.host, a.port)
            print(f"Hum Target listening on {a.host}:{a.port} (Ctrl+C to stop)", flush=True)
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
        status, note = d.status, d.note
        cp = t.ledger.get_checkpoint(d.id)
        if d.status == ACTIVE and cp and cp["k"] == d.k and cp["expires"] > time.time():
            status, note = "suspended", f"signed off; can resume until {_when(cp['expires'])}"
        succ = t.ledger.get_succession(d.id)
        if succ:
            h = succ["history"]
            line = f"replaces {succ['prev_id'][:12]}…; " + (
                f"history from Target {h['from_target']}: {_history_text(h)}" if h else "no history imported")
            note = f"{note}\n{'':34} {line}" if note else line
        line = f"tunnel services: {_services_text(t.ledger.services_of(d.id))}"
        note = f"{note}\n{'':34} {line}" if note else line
        print(f"{d.id:34} {status:12} {d.k:>7}  {KEY_TYPE_NAMES[d.key_type]:8} {d.suite:<6} {_when(d.last_seen)}"
              + (f"\n{'':34} {note}" if note else ""))


def target_log(a):
    t = Target.open(a.dir)
    if a.verify:
        r = t.verify_ledger()
        print(f"Event chain {'intact' if r['chain_ok'] else 'BROKEN at event ' + str(r['first_bad_event'])}: "
              f"{r['events']} events")
        print(f"Merkle tree {'matches the events' if r['merkle_ok'] else 'DOES NOT MATCH the events'}"
              + (f", root {r['root'][:16]}…" if r["root"] else ""))
        print(f"Signed heads: {r['heads'] - len(r['bad_heads'])} of {r['heads']} verify"
              + (f"; BAD at sizes {r['bad_heads']}" if r["bad_heads"] else ""))
        sys.exit(0 if r["ok"] else 1)
    for e in t.ledger.events(a.device, a.limit):
        print(f"{e['seq']:>5}  {_when(e['ts'])}  {(e['device'] or '-')[:12]:12}  {e['kind']:28} {json.dumps(e['detail'])}")


def _read_json(path) -> dict:
    with open(path) as f:
        return json.load(f)


def target_head(a):
    t = Target.open(a.dir)
    head = t.sign_head()
    if a.since:
        old = _read_json(a.since)
        old = old.get("head", old)
        proof = t.ledger.consistency_proof(old["size"], head["size"]) if old["size"] <= head["size"] else []
        head["consistency"] = {"from": old, "proof": [h.hex() for h in proof]}
        if not merkle.verify_consistency(old["size"], head["size"], bytes.fromhex(old["root"]),
                                         bytes.fromhex(head["root"]), proof):
            print(json.dumps(head, indent=2))
            print("hum: this ledger does NOT extend the earlier head: its history has changed", file=sys.stderr)
            sys.exit(1)
    print(json.dumps(head, indent=2))


def target_prove(a):
    t = Target.open(a.dir)
    event = t.ledger.event(a.seq)
    if event is None:
        raise KeyError(f"no event {a.seq}")
    head = t.sign_head()
    print(json.dumps({"hum_inclusion": 1, "event": event, "head": head,
                      "proof": [h.hex() for h in t.ledger.inclusion_proof(a.seq, head["size"])]}, indent=2))


def audit(a):
    """Check a head, consistency proof, inclusion proof or history certificate offline."""
    doc = _read_json(a.file)
    head = doc.get("head", doc)
    key = bytes.fromhex(a.key)
    checks = []

    def check_head(h, what):
        ok = (bytes.fromhex(h["target_key"]) == key and merkle.verify_head(
            int(h["target_key_type"]), key, int(h["size"]), int(h["timestamp"]), bytes.fromhex(h["root"]),
            base64.b64decode(h["signature"])))
        checks.append((ok, f"{what}: size {h['size']}, signed {_when(h['timestamp'] / 1000)}, by this Target"))
        return ok

    if "hum_head" not in head:
        raise ValueError("not a Hum head or proof file")
    check_head(head, "head")
    cons = doc.get("consistency")
    if cons:
        old = cons["from"]
        check_head(old, "earlier head")
        ok = merkle.verify_consistency(int(old["size"]), int(head["size"]), bytes.fromhex(old["root"]),
                                       bytes.fromhex(head["root"]), [bytes.fromhex(x) for x in cons["proof"]])
        checks.append((ok, f"the log of size {head['size']} extends the log of size {old['size']} (append-only)"))
    if a.previous:
        prev = _read_json(a.previous)
        prev = prev.get("head", prev)
        if prev["size"] == head["size"]:
            checks.append((prev["root"] == head["root"], "same size as the previous head, and the same root"))
        elif cons and (cons["from"]["size"], cons["from"]["root"]) == (prev["size"], prev["root"]):
            checks.append((True, "the consistency proof starts from the previous head"))
        else:
            checks.append((False, "no consistency proof from the previous head (make one: hum target head --since)"))
    if "event" in doc:
        e = doc["event"]
        leaf = merkle.leaf_hash(event_leaf(int(e["seq"]), e["ts"], e["device"], e["kind"], e["detail"]))
        ok = merkle.verify_inclusion(leaf, int(e["seq"]) - 1, int(head["size"]), [bytes.fromhex(x) for x in doc["proof"]],
                                     bytes.fromhex(head["root"]))
        checks.append((ok, f"event {e['seq']} ({e['kind']}) is in the log"))
        if e["kind"] == "transferred" and ok:
            print(f"History of device {e['device'][:12]}…: {_history_text(json.loads(e['detail']))}")
    for ok, text in checks:
        print(f"{'OK  ' if ok else 'FAIL'}  {text}")
    sys.exit(0 if checks and all(ok for ok, _ in checks) else 1)


def _history_text(h: dict) -> str:
    ev = h.get("events", {})
    sessions = sum(n for kind, n in ev.items() if kind.startswith("session") or kind == "resumed")
    return (f"{_count(sessions, 'session')}, {_count(ev.get('fork detected', 0), 'fork')}, "
            f"{_count(ev.get('enrolled', 0), 'enrollment')}, {h['status_before']} until transferred")


def _count(n: int, noun: str) -> str:
    return f"{n} {noun}" if n == 1 else f"{n} {noun}s"


def target_transfer(a):
    cert = Target.open(a.dir).transfer(a.device_id, a.note)
    print(json.dumps(cert, indent=2))
    print(f"\nIdentity {a.device_id[:12]}… is closed here. Give this history certificate and this Target's public key"
          "\nto the new owner. The device then enrolls with them using:  hum source enroll NEW_DIR BUNDLE --replaces DIR",
          file=sys.stderr)


def target_import_history(a):
    h = Target.open(a.dir).import_history(a.device_id, _read_json(a.file), bytes.fromhex(a.key))
    print(f"History verified and attached to {a.device_id[:12]}… (previously {h['previous_device'][:12]}…):")
    print(f"  {_history_text(h)}; first seen {_when(h['first_seen'])}, transferred {_when(h['transferred'])}")


def target_release(a):
    Target.open(a.dir).release(a.device_id, a.reason)
    print(f"Released {a.device_id}. It must enroll again with a new bundle.")


def target_grant(a):
    names = Target.open(a.dir).grant(a.device_id, a.service)
    print(f"Device {a.device_id[:12]}… may use: {_services_text(names)} (from its next connection).")


def target_revoke(a):
    names = Target.open(a.dir).revoke(a.device_id, a.service)
    print(f"Device {a.device_id[:12]}… may use: {_services_text(names)} (from its next connection).")


# ------------------------------------------------------------------ source commands
def source_enroll(a):
    old = Device.load(a.replaces) if a.replaces else None
    dev, token = Device.create(a.dir, a.bundle, _key_type(a), a.anchor, a.tpm)

    async def main():
        ch = await enroll(dev, token, replaces=old)
        await ch.close()

    asyncio.run(main())
    print(f"Enrolled device {dev.id} with {dev.state['target']['address']}.")
    if old:
        old.retire()
        print(f"It replaces {old.id}, whose key signed once to link the two and has now been destroyed.")
    if dev.anchor.kind == "tpm":
        print(f"Its identity key is inside the TPM at {dev.anchor.tpm} and cannot be copied.")


def source_send(a):
    dev = Device.load(a.dir)

    async def main():
        ch = await connect(dev, resume=not a.full)
        await ch.send(" ".join(a.message).encode())
        reply = await ch.recv(30)
        if dev.persist_checkpoints and not a.full:
            await ch.sign_off()             # the next send can resume without signing
        else:
            await ch.close()
        return ch, reply

    ch, reply = asyncio.run(main())
    how = " (resumed)" if ch.resumed else ""
    print(f"winding {ch.winding_count}{how}: {reply.decode(errors='replace') if reply is not None else '(no reply)'}")


def source_tunnel(a):
    dev = Device.load(a.dir)
    listens = parse_listens(a.listen)
    _log_to_stdout()

    async def main():
        tunnel = Tunnel(dev, idle_timeout=a.idle_timeout)
        for host, port, name in listens:
            got = await tunnel.listen(host, port, name)
            print(f"Tunnel {host}:{got} -> {name or '(default service)'} at {dev.state['target']['address']}",
                  flush=True)
        if any(host not in LOOPBACK for host, _, _ in listens):
            print("Warning: listening beyond loopback; anyone who can reach it uses this device's identity.",
                  file=sys.stderr)
        try:
            await tunnel.serve_forever()
        finally:
            await tunnel.close()

    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass


def source_status(a):
    print(json.dumps(Device.load(a.dir).describe(), indent=2))


# ------------------------------------------------------------------ tpm commands
def tpm_check(a):
    """Reach the TPM, make a throwaway identity key, sign with it and check the signature."""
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
    c.add_argument("--tpm", help=TPM_HELP)
    c.add_argument("--key-type", choices=KEY_TYPES, help="ed25519 (software default) or p256")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="hum", description="Hum: identity and trust for headless networks.")
    p.add_argument("--version", action="version", version=f"hum {__version__}")
    sub = p.add_subparsers(dest="role", required=True)

    t = sub.add_parser("target", help="run and manage a Target").add_subparsers(dest="cmd", required=True)
    c = t.add_parser("init", help="create a Target")
    c.add_argument("dir"); _anchor_args(c); c.set_defaults(fn=target_init)
    c = t.add_parser("token", help="issue a one-time enrollment bundle")
    c.add_argument("dir"); c.add_argument("--address", required=True, help="HOST:PORT devices will connect to")
    c.add_argument("--suite", choices=SUITE_ALIASES, default="x25519"); c.add_argument("--hours", type=float, default=24)
    c.add_argument("--label", default="")
    c.add_argument("--service", action="append", metavar="NAME",
                   help=f"a tunnel service the device may use (repeat for several; {EVERY_SERVICE} for every service)")
    c.set_defaults(fn=target_token)
    c = t.add_parser("serve", help="accept devices: an echo service, or tunnels to TCP services with --forward")
    c.add_argument("dir"); c.add_argument("--host", default="127.0.0.1"); c.add_argument("--port", type=int, default=7300)
    c.add_argument("--forward", action="append", metavar="[NAME=]HOST:PORT",
                   help="carry device tunnels to this TCP service (repeat for several named services)")
    c.add_argument("--proxy-protocol", action="store_true",
                   help="tell each service the device's address and ID with a PROXY protocol v2 header")
    c.add_argument("--idle-timeout", type=float, default=TUNNEL_IDLE_TIMEOUT, metavar="S",
                   help=f"close a tunnel after S seconds without traffic (0: never; default {TUNNEL_IDLE_TIMEOUT:g})")
    c.set_defaults(fn=target_serve)
    c = t.add_parser("devices", help="list enrolled devices"); c.add_argument("dir"); c.set_defaults(fn=target_devices)
    c = t.add_parser("log", help="show or verify the event log")
    c.add_argument("dir"); c.add_argument("--device"); c.add_argument("--limit", type=int, default=50)
    c.add_argument("--verify", action="store_true"); c.set_defaults(fn=target_log)
    c = t.add_parser("release", help="retire a device's identity, e.g. after a fork; it can then enroll again")
    c.add_argument("dir"); c.add_argument("device_id"); c.add_argument("--reason", default=""); c.set_defaults(fn=target_release)
    c = t.add_parser("grant", help=f"let a device use tunnel services ({EVERY_SERVICE} for every service)")
    c.add_argument("dir"); c.add_argument("device_id"); c.add_argument("service", nargs="+")
    c.set_defaults(fn=target_grant)
    c = t.add_parser("revoke", help="stop a device using tunnel services")
    c.add_argument("dir"); c.add_argument("device_id"); c.add_argument("service", nargs="+")
    c.set_defaults(fn=target_revoke)
    c = t.add_parser("head", help="sign and print the ledger's Merkle tree head")
    c.add_argument("dir"); c.add_argument("--since", metavar="HEAD.json", help="add a consistency proof from this earlier head")
    c.set_defaults(fn=target_head)
    c = t.add_parser("prove", help="print an inclusion proof for one event")
    c.add_argument("dir"); c.add_argument("seq", type=int); c.set_defaults(fn=target_prove)
    c = t.add_parser("transfer", help="close an identity for a change of owner and print its history certificate")
    c.add_argument("dir"); c.add_argument("device_id"); c.add_argument("--note", default="")
    c.set_defaults(fn=target_transfer)
    c = t.add_parser("import-history", help="verify a previous owner's history certificate for a device")
    c.add_argument("dir"); c.add_argument("device_id"); c.add_argument("file")
    c.add_argument("--key", required=True, help="the previous owner's Target public key (hex)")
    c.set_defaults(fn=target_import_history)

    s = sub.add_parser("source", help="enroll and run a device").add_subparsers(dest="cmd", required=True)
    c = s.add_parser("enroll", help="enroll with a bundle from the Target")
    c.add_argument("dir"); c.add_argument("bundle"); _anchor_args(c)
    c.add_argument("--replaces", metavar="OLD_DIR", help="the identity this one succeeds (e.g. under a previous owner)")
    c.set_defaults(fn=source_enroll)
    c = s.add_parser("send", help="authenticate and send a message")
    c.add_argument("dir"); c.add_argument("message", nargs="+")
    c.add_argument("--full", action="store_true", help="authenticate in full: don't resume, don't sign off")
    c.set_defaults(fn=source_send)
    c = s.add_parser("tunnel", help="carry local TCP ports to services at the Target")
    c.add_argument("dir"); c.add_argument("listen", nargs="+", metavar="[HOST:]PORT[=NAME]",
                                          help="local port to accept on (loopback unless a host is given), "
                                               "and the Target's service name for it")
    c.add_argument("--idle-timeout", type=float, default=TUNNEL_IDLE_TIMEOUT, metavar="S",
                   help=f"close a tunnel after S seconds without traffic (0: never; default {TUNNEL_IDLE_TIMEOUT:g})")
    c.set_defaults(fn=source_tunnel)
    c = s.add_parser("status", help="show this device"); c.add_argument("dir"); c.set_defaults(fn=source_status)

    s = sub.add_parser("tpm", help="check a TPM 2.0 for use as an anchor").add_subparsers(dest="cmd", required=True)
    c = s.add_parser("check", help="reach the TPM and test signing with a key inside it")
    c.add_argument("--tpm", help=TPM_HELP); c.set_defaults(fn=tpm_check)

    c = sub.add_parser("audit", help="verify a signed head, proof or history certificate offline, with only the "
                       "Target's public key")
    c.add_argument("file"); c.add_argument("--key", required=True, help="the Target's public key (hex)")
    c.add_argument("--previous", metavar="HEAD.json", help="an earlier head this one must extend")
    c.set_defaults(fn=audit)
    return p


def main(argv=None):
    a = build_parser().parse_args(argv)
    try:
        a.fn(a)
    except (Rejected, ProtocolError, TpmError, FileExistsError, FileNotFoundError, ValueError, KeyError,
            OSError) as e:
        print(f"hum: {e}", file=sys.stderr)
        sys.exit(1)


if __name__ == "__main__":
    main()
