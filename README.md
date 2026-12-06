# Hum

**Identity and trust for headless networks, built only from vetted cryptography.**

Hum lets unattended devices — sensors, gateways, edge nodes, autonomous agents — prove who they are to a server (a *Target*) and talk to it securely, without running a certificate authority. Every device has a key that stays in its anchor (a key file, or a TPM 2.0 chip that never lets it out), and every authentication extends a cryptographic history, the **winding**. If a device's identity is ever copied, the copy and the original end up with two different histories, and Hum detects it.

> **Status: v0.1, pre-release, not yet independently audited.** The protocol uses only standard primitives and is tested against the attacks listed in [SECURITY.md](SECURITY.md), but a new protocol needs outside review before it protects anything important. Production use is gated on v1.0 (audit + formal model).

## What it does

- **Mutual authentication.** Devices sign with their enrolled key; the Target signs with the key each device pinned at enrollment.
- **Keys that can't be copied.** With the TPM 2.0 anchor, the identity key is generated inside the TPM and never leaves it.
- **Encrypted sessions** with forward secrecy (X25519 / ECDH P-256, optionally hybrid post-quantum with ML-KEM-768; ChaCha20-Poly1305 / AES-256-GCM).
- **Clone detection.** Each authentication turns the winding: `w(k+1) = HKDF(w(k), session secret, transcript)`. One identity with two histories is a *fork*; the Target quarantines it automatically.
- **Survives the real world.** Lost acknowledgments, power loss mid-handshake and crashes recover without opening a path for clones.
- **A tamper-evident ledger** of every enrollment, session, refusal and fork.

The full protocol is in [SPEC.md](SPEC.md).

## Quick start

Requires Python 3.9+.

```sh
pip install .            # from this repository; installs the `hum` command

# On the server
hum target init ./target
hum target token ./target --address 192.168.1.10:7300 > bundle.txt   # one-time, one device
hum target serve ./target --host 0.0.0.0 --port 7300                  # echo service for trying it out

# On the device (deliver bundle.txt privately: it contains a secret)
hum source enroll ./device "$(cat bundle.txt)"
hum source send ./device "temperature 21.4"        # -> winding 1: received: temperature 21.4
hum source status ./device

# Back on the server
hum target devices ./target
hum target log ./target --verify
```

Options: `--suite x25519|p256|pq` on `target token` (`p256` uses only FIPS-approved algorithms; `pq` adds ML-KEM-768); `--anchor software|tpm` and `--key-type ed25519|p256` on `target init` and `source enroll`. If a device is quarantined after a fork, find the copy, then `hum target release ./target DEVICE_ID` and enroll it again with a new bundle.

To see the whole story — enrollment, sessions, a clone, the fork, quarantine and re-enrollment — run:

```sh
python examples/demo.py
```

## Keys inside a TPM 2.0

On a device with a TPM 2.0 (most x86 boards, many ARM gateways, cloud VMs with a virtual TPM), Hum can keep the identity key in the TPM:

```sh
hum tpm check                                              # can Hum use this TPM?
hum source enroll ./device "$(cat bundle.txt)" --anchor tpm
```

The TPM generates an ECDSA P-256 key that it will never export. `device.tpmkey` holds only a blob the TPM encrypted for itself, so a copy of the device's files can't authenticate from anywhere else. A Target can keep its key in a TPM the same way: `hum target init ./target --anchor tpm`.

Hum uses `/dev/tpmrm0` by default; the user running Hum needs access to it (usually membership of the `tss` group). Pick another TPM with `--tpm` or the `HUM_TPM` environment variable:

- `device:/dev/tpmrm0` — a hardware or firmware TPM, through the Linux kernel's resource manager
- `swtpm:host=127.0.0.1,port=2321` — the [swtpm](https://github.com/stefanberger/swtpm) software TPM

To try it without TPM hardware, run swtpm (`apt install swtpm` or `brew install swtpm`):

```sh
mkdir -p /tmp/hum-tpm
swtpm socket --tpm2 --tpmstate dir=/tmp/hum-tpm --flags not-need-init,startup-clear \
      --server type=tcp,port=2321,bindaddr=127.0.0.1 --ctrl type=tcp,port=2322,bindaddr=127.0.0.1 \
      --log file=/tmp/hum-tpm/swtpm.log &
export HUM_TPM=swtpm:host=127.0.0.1,port=2321
hum tpm check
```

swtpm keeps its secrets in an ordinary state file, so it is for development and testing only: whoever copies that file has copied the TPM.

Hum talks to the TPM through its own small command client (`hum/tpm.py`, standard library only); all the cryptography happens inside the TPM. Not yet available: proving to the Target that a key really is in a TPM (attestation, v0.3), and TPM access on Windows.

## Use it from Python

```python
import asyncio
from hum import Device, Target, connect, enroll, serve

async def main():
    target = Target.init("./target")                 # or Target.open("./target")

    async def handle(device_id: str, data: bytes):
        return b"ok"                                  # your service; return None for no reply

    server = await serve(target, handle, "0.0.0.0", 7300)

    bundle = target.issue_token(suite=1, hours=24, address="127.0.0.1:7300")
    device, token = Device.create("./device", bundle) # on the device; anchor="tpm" keeps the key in a TPM
    await (await enroll(device, token)).close()       # enrollment, once

    channel = await connect(device)                   # a new session each time
    await channel.send(b"hello")
    print(await channel.recv())
    await channel.close()

asyncio.run(main())
```

The handshake itself is transport-independent: `Target.handshake()` and `Device.session_handshake()` turn bytes into bytes, so Hum can run over UDP, serial links or message queues as well as the included TCP transport.

## Using Hum in a product

Hum is MIT-licensed: use it in commercial and non-commercial products alike. Its only dependency is [`cryptography`](https://cryptography.io) (Apache-2.0 / BSD). Before v1.0 the wire format may still change; from v1.0 it will be frozen and versioned. For regulated environments, use suite 2 on a FIPS-validated cryptographic module. See [SECURITY.md](SECURITY.md) for the threat model, the limitations, and how to report a vulnerability.

## Development

```sh
pip install -e ".[test]"
pytest
```

The tests attack the protocol directly: replayed and altered messages, a man in the middle, impostor Targets and devices, clones in every order, restored backups, lost acknowledgments, crashes, downgrade attempts, lockout attempts, and fuzzed input. The TPM tests start their own swtpm processes and are skipped if swtpm isn't installed (set `HUM_REQUIRE_SWTPM=1` to make that a failure, as CI does).

```
hum/
  wire.py      message format (one encoding per message, strict parsing)
  crypto.py    cipher suites, signatures, HKDF/HMAC, transcript
  anchors.py   where identity keys live: a key file, or a TPM 2.0
  tpm.py       a small TPM 2.0 command client (create, load, sign)
  winding.py   the winding: proof, advance, first state at enrollment
  target.py    the Target: tokens, verification, fork detection, rate limiting
  source.py    the device side
  ledger.py    devices, tokens, hash-chained event log (SQLite)
  session.py   encrypted records
  net.py       TCP transport (asyncio)
  cli.py       the `hum` command
tests/         attack and integration tests
examples/      demo.py
```

## Roadmap

v0.2 TPM 2.0 anchor (done), Sign-off with checkpoint tokens, signed Merkle ledger · v0.3 attestation, secure elements, Rust SDK · v0.4 daemon API, metrics, Sentinel dashboard · v1.0 independent audit and formal model. Details in [SPEC.md](SPEC.md#12-roadmap).

## License

MIT — see [LICENSE](LICENSE).
