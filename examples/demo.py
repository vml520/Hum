"""A walk through Hum over real TCP on this machine:

    1. a Target starts and issues a one-time enrollment bundle
    2. a device enrolls and opens three sessions; each one turns the winding. Each session ends
       with Sign-off, so the next one resumes from a Checkpoint Token without the device signing
    3. someone copies the device's files: a clone
    4. the clone gets in while the original is away... and the original's return exposes the fork
    5. the Target quarantines the identity; an operator releases it and the device re-enrolls
    6. the Target signs its ledger's Merkle head, and one event is proven to be in the log

Run from the repository root:   python examples/demo.py
"""
import asyncio
import shutil
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from hum import Device, Rejected, Target, connect, enroll, merkle, serve   # noqa: E402
from hum.ledger import event_leaf                                           # noqa: E402
from hum.source import parse_bundle                                         # noqa: E402


async def main():
    work = Path(tempfile.mkdtemp(prefix="hum-demo-"))
    target = Target.init(work / "target")

    async def service(device_id, data):
        return b"ok: " + data

    server = await serve(target, service, "127.0.0.1", 0)
    port = server.sockets[0].getsockname()[1]
    print(f"Target listening on 127.0.0.1:{port}  (files in {work})\n")

    bundle = target.issue_token(suite=1, hours=1, label="sensor-7", address=f"127.0.0.1:{port}")
    device, token = Device.create(work / "sensor-7", bundle)
    ch = await enroll(device, token)
    await ch.close()
    print(f"Enrolled: device {device.id[:12]}…; winding count {device.winding.k}")

    for reading in (b"21.4C", b"21.6C", b"21.9C"):
        ch = await connect(device)                       # resumes if it holds a Checkpoint Token
        await ch.send(reading)
        reply = await ch.recv()
        await ch.sign_off()                              # ...and asks for one at the end
        how = "resumed, no device signature" if ch.resumed else "full, device signed"
        print(f"Session: winding {ch.winding_count}  sent {reading.decode()}  -> {reply.decode()}   ({how})")

    shutil.copytree(work / "sensor-7", work / "clone")
    clone = Device.load(work / "clone")
    print("\nSomeone copies the device's files (its key and winding): a clone.")

    ch = await connect(clone)
    await ch.close()
    print(f"Clone:   gets in once (winding {ch.winding_count}): one identity now has two histories.")

    try:
        await connect(device)
    except Rejected:
        print("Device:  refused. Its winding no longer matches: the Target has detected the fork.")
    rec = target.ledger.get_device(device.id)
    print(f"Target:  identity {rec.status}  ({rec.note})")
    try:
        await connect(clone)
    except Rejected:
        print("Clone:   refused too. Nobody uses this identity until an operator acts.\n")

    target.release(device.id, "unit inspected and wiped")
    b = parse_bundle(target.issue_token(suite=1, hours=1, label="sensor-7 again", address=f"127.0.0.1:{port}"))
    ch = await enroll(device, {"token_id": b["token_id"], "token": b["token"]})
    await ch.close()
    ch = await connect(device)
    await ch.close()
    print(f"Operator released the identity; the device re-enrolled and is back at winding {ch.winding_count}.")

    report = target.verify_ledger()
    print(f"\nLedger: {report['events']} events, hash chain {'intact' if report['chain_ok'] else 'BROKEN'}, "
          f"Merkle tree {'consistent' if report['merkle_ok'] else 'BROKEN'}:")
    for e in target.ledger.events(limit=30):
        print(f"  {e['seq']:>3}  {e['kind']:44} {(e['device'] or '')[:12]}")

    head = target.sign_head()
    fork = next(e for e in target.ledger.events(limit=100) if e["kind"] == "fork detected")
    ev = target.ledger.event(fork["seq"])
    proof = target.ledger.inclusion_proof(fork["seq"], head["size"])
    ok = merkle.verify_inclusion(merkle.leaf_hash(event_leaf(ev["seq"], ev["ts"], ev["device"], ev["kind"], ev["detail"])),
                                 fork["seq"] - 1, head["size"], proof, bytes.fromhex(head["root"]))
    print(f"\nSigned head: size {head['size']}, root {head['root'][:16]}…")
    print(f"The 'fork detected' event is provably in it ({len(proof)} hashes): {'verified' if ok else 'FAILED'}")
    server.close()
    await server.wait_closed()


if __name__ == "__main__":
    asyncio.run(main())
