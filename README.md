# Hum

**Identity and trust for headless networks, built only from vetted cryptography.**

Hum lets unattended devices — sensors, gateways, edge nodes, autonomous agents — prove who they are to a server (a *Target*) and talk to it securely, without running a certificate authority. Every device has a key that stays in its anchor (a key file, or a TPM 2.0 chip that never lets it out), and every authentication extends a cryptographic history, the **winding**. If a device's identity is ever copied, the copy and the original end up with two different histories, and Hum detects it.

> **Status: v0.3, pre-release, not yet independently audited.** The protocol uses only standard primitives and is tested against the attacks listed in [SECURITY.md](SECURITY.md), but a new protocol needs outside review before it protects anything important. Production use is gated on v1.0 (audit + formal model).

## What it does

- **Mutual authentication.** Devices sign with their enrolled key; the Target signs with the key each device pinned at enrollment.
- **Keys that can't be copied.** With the TPM 2.0 anchor, the identity key is generated inside the TPM and never leaves it.
- **Encrypted sessions** with forward secrecy (X25519 / ECDH P-256, optionally hybrid post-quantum with ML-KEM-768; ChaCha20-Poly1305 / AES-256-GCM).
- **Clone detection.** Each authentication turns the winding: `w(k+1) = HKDF(w(k), session secret, transcript)`. One identity with two histories is a *fork*; the Target quarantines it automatically.
- **Survives the real world.** Lost acknowledgments, power loss mid-handshake and crashes recover without opening a path for clones.
- **Sign-off and fast resumption.** A device can end a session with a signed Checkpoint Token and resume next time without signing, which helps devices whose hardware signs slowly.
- **Change of owner.** A device that changes hands gets a brand-new key, while its old key vouches for it once, so the new owner can verify its history from the previous owner.
- **Works with the protocols you already use.** Tunnels carry MQTT, HTTP, Modbus/TCP or any TCP protocol over Hum with no change to clients or servers, and exporters give applications keys bound to a session (for example a pre-shared key for standard TLS).
- **An auditable ledger** of every enrollment, session, sign-off, refusal and fork: a hash chain and a Merkle tree with Target-signed heads, so outsiders can verify that history was only ever appended to.

The full protocol is in [SPEC.md](SPEC.md).

## Quick start

Requires Python 3.10+.

```sh
pip install .            # from this repository; installs the `hum` command

# On the server
hum target init ./target
hum target token ./target --address 192.168.1.10:7300 > bundle.txt   # one-time, one device
hum target serve ./target --host 0.0.0.0 --port 7300                  # echo service for trying it out

# On the device (deliver bundle.txt privately: it contains a secret)
hum source enroll ./device "$(cat bundle.txt)"
hum source send ./device "temperature 21.4"        # -> winding 1: received: temperature 21.4
hum source send ./device "temperature 21.6"        # -> winding 2 (resumed): ... (it signed off last time)
hum source status ./device

# Back on the server
hum target devices ./target
hum target log ./target --verify
hum target head ./target > head.json                   # a signed Merkle head for an auditor to keep
```

Options: `--suite x25519|p256|pq` on `target token` (`p256` uses only FIPS-approved algorithms; `pq` adds ML-KEM-768); `--anchor software|tpm` and `--key-type ed25519|p256` on `target init` and `source enroll`. If a device is quarantined after a fork, find the copy, then `hum target release ./target DEVICE_ID` and enroll it again with a new bundle.

`hum source send` signs off after each message when it can, so the next send resumes; add `--full` to authenticate in full instead.

To see the whole story — enrollment, sessions, Sign-off and resumption, a clone, the fork, quarantine, re-enrollment and a signed ledger proof — run:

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
- `swtpm:host=127.0.0.1,port=2321` — the [swtpm](https://github.com/stefanberger/swtpm) software TPM (or `swtpm:path=SOCKET` for its Unix socket)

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

Hum talks to the TPM through its own small command client (`hum/tpm.py`, standard library only); all the cryptography happens inside the TPM. Not yet available: proving to the Target that a key really is in a TPM (attestation, planned for v0.6), and TPM access on Windows.

## Sign-off and resumption

```python
channel = await connect(device)        # resumes automatically if the device holds a Checkpoint Token
await channel.send(b"reading")
await channel.sign_off()               # instead of close(): ask for a Checkpoint Token
```

On resumption the device proves itself with a MAC from the token's secret instead of a signature. Everything else stays: the Target signs, the key exchange is fresh, and the winding turns and is checked, so a clone holding a copied token is still caught as a fork. A token works once, expires after 24 hours (`Policy.checkpoint_lifetime`), and any other session revokes it; if the Target declines one, `connect` simply falls back to a full session. With a TPM anchor the token is kept in memory only, never on disk.

## Auditing the ledger

The Target's event log is also a Merkle tree, built as in Certificate Transparency (RFC 9162). The Target signs tree heads with its identity key, and anyone with that public key can check them offline:

```sh
hum target head ./target > head-monday.json                               # keep this somewhere safe
hum target head ./target --since head-monday.json > head-tuesday.json     # adds a consistency proof
hum audit head-tuesday.json --key TARGET_KEY --previous head-monday.json  # was the log only appended to?
hum target prove ./target 12 > proof.json                                 # event 12 is in the log
hum audit proof.json --key TARGET_KEY
```

`TARGET_KEY` is the public key `hum target init` printed (it is also the `target_key` field of every head). Whoever holds the Target's keys could rebuild a self-consistent ledger, but not one that extends a head someone else already kept.

## Changing owners

When a device changes hands, it gets a brand-new identity key under its new owner, and its history comes along as a certificate the new owner can check:

```sh
# Previous owner: close the identity and export its history
hum target transfer ./target DEVICE_ID --note "sold" > history.json
#   give the new owner history.json and this Target's public key

# New owner: check the history (before buying, if you like)
hum audit history.json --key PREVIOUS_TARGET_KEY

# On the device, with the new owner's bundle: a new key; the old key signs once, then is destroyed
hum source enroll ./device-new "$(cat bundle.txt)" --replaces ./device

# New owner: attach the verified history to the new identity
hum target import-history ./target NEW_DEVICE_ID history.json --key PREVIOUS_TARGET_KEY
hum target devices ./target            # shows what it replaces: sessions, forks, status when transferred
```

The certificate is accepted only for the identity the device proved it held, and only if it is in the previous owner's signed log. The same `--replaces` with the same Target rotates a device's key; the old identity is released automatically.

## Tunnels: MQTT, HTTP, Modbus over Hum

A tunnel carries any TCP protocol over Hum, the way stunnel carries one over TLS. The client and the server stay exactly as they are; only enrolled, active devices get through, each to the services granted to it, and every connection is in the ledger.

```sh
# On the server, next to your MQTT broker and web service (both listening on 127.0.0.1 only)
hum target serve ./target --host 0.0.0.0 --forward mqtt=127.0.0.1:1883 --forward http=127.0.0.1:8080
hum target grant ./target DEVICE_ID mqtt http      # devices may use only the services granted to them

# On the device
hum source tunnel ./device 1883=mqtt 8080=http

# Apps on the device now talk to localhost, unchanged
mosquitto_pub -h 127.0.0.1 -p 1883 -t sensors/temp -m 21.5
curl http://127.0.0.1:8080/
```

Grant a new device its services when you issue its bundle (`hum target token ... --service mqtt --service http`), or later with `hum target grant` and `hum target revoke`; `*` grants every service, and `hum target devices` lists each device's. A device asking for any other service is refused, and the refusal is logged.

Each connection is its own Hum session; after the first, connections resume from a Checkpoint Token, so the device doesn't sign again. Add `--proxy-protocol` on the server to tell each service which device is connecting: a standard PROXY protocol v2 header (read by HAProxy, nginx, Envoy and others) carries the device's address and its device ID. Two rules: keep services reachable only through the Target, and keep the device's tunnel on loopback (the default), since any program that can reach it uses the device's identity.

Tunnels need a TCP connection. For protocols over UDP (CoAP, LwM2M) and for low-power radio networks (LoRaWAN), the plan is to pair Hum's identity with the standards built for constrained networks (EDHOC/OSCORE or DTLS); see the [roadmap](SPEC.md#12-roadmap).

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
    psk = channel.export("myapp tls psk")             # 32 bytes, the same at both ends, unique to this session
    await channel.sign_off()                          # or close(); sign_off lets the next connect resume

asyncio.run(main())
```

Tunnels from Python: `serve_tunnels(target, ["mqtt=127.0.0.1:1883"])` on the server with `target.grant(device_id, ["mqtt"])` (or `services=["mqtt"]` on `issue_token`), and `Tunnel(device)` with `await tunnel.listen("127.0.0.1", 1883, "mqtt")` on the device. For your own protocol on top of sessions, `serve_channels(target, on_channel)` hands you each authenticated `Channel`, and `Target.authorize()` applies the same grants to services you name yourself.

The handshake itself is transport-independent: `Target.handshake()` and `Device.session_handshake()` turn bytes into bytes, so Hum can run over any link that delivers messages in order (serial links, message queues) as well as the included TCP transport.

## Using Hum in a product

Hum is MIT-licensed: use it in commercial and non-commercial products alike. Its only dependency is [`cryptography`](https://cryptography.io) (Apache-2.0 / BSD). Before v1.0 the wire format may still change; from v1.0 it will be frozen and versioned. For regulated environments, use suite 2 on a FIPS-validated cryptographic module. See [SECURITY.md](SECURITY.md) for the threat model, the limitations, and how to report a vulnerability.

## Development

```sh
pip install -e ".[test]"
pytest
```

[CONTRIBUTING.md](CONTRIBUTING.md) has the rules for documentation and code comments, and the release checklist; `tests/test_docs.py` checks the rules a machine can check.

The tests attack the protocol directly: replayed and altered messages, a man in the middle, impostor Targets and devices, clones in every order, restored backups, lost acknowledgments, crashes, downgrade attempts, lockout attempts, and fuzzed input; reused, expired, forged and copied Checkpoint Tokens; forged history certificates and succession proofs; devices that are no longer active, or weren't granted the service, trying to reach tunneled services; two holders of one Checkpoint Token racing to resume; and edited, deleted and rewritten ledger history. The TPM tests start their own swtpm processes and are skipped if swtpm isn't installed (set `HUM_REQUIRE_SWTPM=1` to make that a failure, as CI does). The tunnel tests run HTTP and, if [mosquitto](https://mosquitto.org) is installed, a real MQTT broker and its standard clients through a tunnel (`HUM_REQUIRE_MOSQUITTO=1` requires it).

```
hum/
  wire.py      message format (one encoding per message, strict parsing)
  crypto.py    cipher suites, signatures, HKDF/HMAC, transcript
  anchors.py   where identity keys live: a key file, or a TPM 2.0
  tpm.py       a small TPM 2.0 command client (create, load, sign)
  winding.py   the winding: proof, advance, first state at enrollment
  target.py    the Target: tokens, verification, fork detection, rate limiting
  source.py    the device side
  ledger.py    devices, tokens, checkpoints, successions, event log: hash chain + Merkle tree (SQLite)
  merkle.py    Merkle tree, proofs and signed heads (RFC 9162 construction)
  session.py   encrypted records, checkpoint secrets, exporters
  net.py       TCP transport (asyncio)
  tunnel.py    TCP protocols carried over Hum (device and Target sides)
  cli.py       the `hum` command
tests/         attack, integration and documentation tests
examples/      demo.py
```

## Roadmap

- **v0.3 (current):** change of owner, tunnels for TCP protocols, exporters
- **v0.4:** releases and project basics: PyPI with signed releases, changelog and compatibility policy, test vectors, fuzzing, type checking; per-device service permissions (already in the repository)
- **v0.5:** operating a Target: safe backup and restore, Target key rotation, high availability, logging and metrics, packaging for servers, key update in long sessions
- **v0.6:** devices and constrained networks: Rust/C implementation, CoAP/LwM2M over UDP and LoRaWAN via EDHOC/OSCORE or DTLS, reverse tunnels, attestation, secure elements
- **v0.7:** fleet tools: daemon API and the Sentinel dashboard
- **v1.0:** independent audit and formal model; wire format frozen

Details in [SPEC.md](SPEC.md#12-roadmap).

## License

MIT — see [LICENSE](LICENSE).
