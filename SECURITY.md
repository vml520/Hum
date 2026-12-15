# Security

## Status

Hum v0.3 is a **pre-release reference implementation that has not been independently audited.** It is built only from standard cryptographic primitives (via the `cryptography` package) and is tested against the attacks listed below, but a new protocol needs outside review before anyone relies on it. Until v1.0 — which is gated on an independent audit and a formal model of the handshake — do not use Hum as the only protection for anything that matters.

## Reporting a vulnerability

Please report suspected vulnerabilities privately through GitHub's **Security → Report a vulnerability** on this repository, not in public issues. Include the version, what you found, and how to reproduce it.

## Threat model

**The attacker may:**
- read, drop, delay, replay, reorder, alter and inject any network traffic between Sources and Targets;
- know every public value: device IDs, public keys, cipher suites, the protocol itself;
- run any number of their own devices and connect from many addresses;
- copy all of a device's files (with a software anchor this copies the identity; with a TPM anchor it does not);
- restore a device from an old backup.

**Trusted:** the Target, its identity key (`target.key`, or the TPM holding `target.tpmkey`) and ledger key (`ledger.key`); the private delivery of each enrollment bundle to its device; the device's anchor while the device is running genuine software.

## What Hum v0.3 provides (each covered by tests in `tests/`)

- **Mutual authentication.** A device proves its enrolled key; the Target proves the key the device pinned at enrollment. Impostors on either side are refused.
- **No man-in-the-middle, no replay.** Both parties sign a transcript that includes both fresh key shares and nonces.
- **Confidential, authenticated sessions with forward secrecy.** Session keys come from ephemeral key exchange (and the winding), so later theft of identity keys or winding states doesn't decrypt recorded sessions. Records can't be altered, replayed, dropped or reordered unnoticed.
- **Clone detection.** One identity with two histories is a fork: detected and quarantined. A clone and the original can't both keep working.
- **Recovery from lost acknowledgments and crashes,** without opening a path for clones (the signed RETRY flag).
- **No downgrade.** The cipher suite is fixed at enrollment.
- **No lockout by others.** An attacker can't get a device quarantined without its key, and failed attempts are rate-limited per network address, never per device.
- **Tamper-evident, auditable log.** The ledger's events form a hash chain and a Merkle tree (as in Certificate Transparency). The Target signs tree heads; inclusion and consistency proofs let an outside auditor holding only the Target's public key confirm an event is logged and that the log was only ever appended to, even if whoever runs the Target rewrites it later.
- **Resumption that weakens nothing else.** A Checkpoint Token from Sign-off lets the next connection skip the device's signature only. The Target still signs, the key exchange is fresh, the winding turns and is checked as usual, and the token is single-use, expires, and is revoked by any other session. A copy holding the token is caught as a fork.
- **Secrets encrypted at rest** on the Target (winding states, enrollment tokens).
- **Change of owner without carrying over secrets.** A device gets a brand-new key for its new owner; its old key signs once to link the two and is then destroyed. The previous owner's signed history certificate is accepted only for the identity the device proved it held.
- **Only enrolled, active devices reach tunneled services.** Each tunnel connection is a full or resumed Hum session, logged and fork-checked like any other; a released, transferred or quarantined device is refused before any byte reaches the service.
- **Application keys bound to a session.** Exporter outputs are the same at both ends and different for every session, label, context and length. By construction they are unknown to anyone else and reveal nothing about the session's own keys: they come from a separate secret that is never used to encrypt.
- **Identity keys that can't be copied,** with the TPM 2.0 anchor: the key is generated inside the TPM as non-exportable, and a copy of the device's files can't sign anywhere else (tested against the swtpm software TPM).

## Limitations (what v0.3 does not do)

- **Software anchors can be copied.** With a key file, anyone who reads the device's storage holds its identity. Hum then *detects* the copy, but only once both copies have been used: a clone can authenticate until the original next connects (or, if the clone went first, until the clone's history is contradicted). The TPM 2.0 anchor stops copying outright; use it wherever a device has a TPM.
- **The Target can't tell which copy is genuine** after a fork. It quarantines the identity; an operator decides.
- **Restoring a device from a backup looks like a clone** and quarantines it. This is intended: a restored device must enroll again.
- **A compromised device that is still running** can use its own anchor. Hardware keys prevent copying, not misuse by malware on the device. Measured-boot attestation is planned (v0.6).
- **The Target can't verify where a device's key lives.** A device enrolled with `--anchor tpm` says it uses a TPM P-256 key, and the Target can't yet check that claim (TPM attestation is planned for v0.6). The one-time bundle still decides who may enroll.
- **swtpm is a test tool.** The software TPM keeps its secrets in a state file: copy the file and you have copied the TPM. Use a hardware or firmware TPM in production.
- **Someone holding a device can use its TPM key** while they have it (without extracting it), like any hardware key. If they relay its signatures to a copy running elsewhere, the winding exposes the fork.
- **A compromised Target** compromises everything it serves. Protect `target.key` and `ledger.key`.
- **Device IDs travel in the clear.** Anyone watching can see which device connects (no identity hiding). The Target also answers "unknown device" differently from a failed proof, so enrollment status can be probed.
- **Authentication isn't post-quantum.** Suite 3 protects session confidentiality against a future quantum computer; signatures are still Ed25519 / P-256.
- **Denial of service by the network** (dropping traffic) can't be prevented by any protocol. Refused attempts are logged, so a large distributed flood grows the ledger.
- **Enrollment depends on the bundle staying secret** until it's used (single use, 24 hours by default).
- **A Checkpoint Token is a bearer secret** until it is used or expires (24 hours by default). With a software anchor it is stored next to the key file, which exposes nothing new; with a TPM anchor it is held in memory only, so a TPM device resumes only within one running process.
- **A history certificate is the previous owner's statement.** It proves what their Target recorded and committed to in its append-only log, not that they recorded everything. Get the previous owner's Target public key from them directly, not from the certificate.
- **The log protects history only as far as signed heads travel.** Someone holding the Target's keys can rebuild a self-consistent ledger; what exposes it is a head an auditor saved earlier. Have something outside the Target collect heads regularly (`hum target head`, checked with `hum audit`).
- **A tunnel is only as private as its endpoints.** On the device, any program that can connect to the tunnel's listening port uses the device's identity; keep it on loopback (the default) and keep untrusted software off the device. On the server, a service that is reachable other than through the Target bypasses Hum entirely; bind it to loopback or firewall it. Between the Target and the service, traffic is plain TCP unless you protect that hop.
- **Tunnels carry TCP only,** and services on the device can't yet be reached from the server side (reverse tunnels are planned for v0.6). Every active device may use every service a Target forwards; per-device service permissions come in v0.4 and are already in the repository ([SPEC §5.14](SPEC.md#514-tunnels)). Protocols over UDP (CoAP, LwM2M) and low-power radio networks (LoRaWAN) are not carried.
- **Restoring the Target's ledger from a backup** puts it behind the devices' windings, so devices look like forks and are quarantined. A safe restore procedure is planned (v0.5); until then keep the ledger on durable, replicated storage rather than relying on restores.
- **The Target's identity key can't yet be rotated.** Devices pin it at enrollment; rotation and recovery after compromise are planned (v0.5).
- **Not yet implemented:** secure element anchors and attestation (planned for v0.6), TPM access on Windows.

## Operating a Target safely

- Keep `target.key` and `ledger.key` readable only by the Target's user, and back them up together with `ledger.sqlite`. Without `ledger.key` the stored winding states can't be read and every device must enroll again. Restoring an *older* `ledger.sqlite` makes devices look like forks (see Limitations).
- With tunnels, bind each service to loopback (or firewall it) so the only way in is through the Target, and use `--proxy-protocol` if the service should know which device is connecting. Grant each device only the services it needs (`--service` on `hum target token`, `hum target grant`).
- Deliver each enrollment bundle privately, and only to the device it's for; issue a fresh one per device.
- Run `hum target log --verify` regularly, and treat a `fork detected` event as a security incident: find the copy before releasing the identity.
- Keep signed ledger heads somewhere the Target's operators can't edit, and check each new one against the last with `hum target head --since LAST.json` and `hum audit`.
- Enroll devices with `--anchor tpm` wherever they have a TPM 2.0, especially in places where someone could open them. Run `hum tpm check` on the device first.
- For regulated environments, use suite 2 (FIPS-approved algorithms) on a FIPS-validated cryptographic module.
