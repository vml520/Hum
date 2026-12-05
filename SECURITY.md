# Security

## Status

Hum v0.1 is a **pre-release reference implementation that has not been independently audited.** It is built only from standard cryptographic primitives (via the `cryptography` package) and is tested against the attacks listed below, but a new protocol needs outside review before anyone relies on it. Until v1.0 — which is gated on an independent audit and a formal model of the handshake — do not use Hum as the only protection for anything that matters.

## Reporting a vulnerability

Please report suspected vulnerabilities privately through GitHub's **Security → Report a vulnerability** on this repository, not in public issues. Include the version, what you found, and how to reproduce it.

## Threat model

**The attacker may:**
- read, drop, delay, replay, reorder, alter and inject any network traffic between Sources and Targets;
- know every public value: device IDs, public keys, cipher suites, the protocol itself;
- run any number of their own devices and connect from many addresses;
- copy a device's files, if the device uses a software anchor (key file);
- restore a device from an old backup.

**Trusted:** the Target, its identity key (`target.key`) and ledger key (`ledger.key`); the private delivery of each enrollment bundle to its device; the device's anchor while the device is running genuine software.

## What Hum v0.1 provides (each covered by tests in `tests/`)

- **Mutual authentication.** A device proves its enrolled key; the Target proves the key the device pinned at enrollment. Impostors on either side are refused.
- **No man-in-the-middle, no replay.** Both parties sign a transcript that includes both fresh key shares and nonces.
- **Confidential, authenticated sessions with forward secrecy.** Session keys come from ephemeral key exchange (and the winding), so later theft of identity keys or winding states doesn't decrypt recorded sessions. Records can't be altered, replayed, dropped or reordered unnoticed.
- **Clone detection.** One identity with two histories is a fork: detected and quarantined. A clone and the original can't both keep working.
- **Recovery from lost acknowledgments and crashes,** without opening a path for clones (the signed RETRY flag).
- **No downgrade.** The cipher suite is fixed at enrollment.
- **No lockout by others.** An attacker can't get a device quarantined without its key, and failed attempts are rate-limited per network address, never per device.
- **Tamper-evident log.** The ledger's events form a hash chain; editing past events breaks it.
- **Secrets encrypted at rest** on the Target (winding states, enrollment tokens).

## Limitations (what v0.1 does not do)

- **Software anchors can be copied.** With a key file, anyone who reads the device's storage holds its identity. Hum then *detects* the copy, but only once both copies have been used: a clone can authenticate until the original next connects (or, if the clone went first, until the clone's history is contradicted). Hardware anchors (planned) stop copying outright.
- **The Target can't tell which copy is genuine** after a fork. It quarantines the identity; an operator decides.
- **Restoring a device from a backup looks like a clone** and quarantines it. This is intended: a restored device must enroll again.
- **A compromised device that is still running** can use its own anchor. Hardware keys prevent copying, not misuse by malware on the device. Measured-boot attestation is planned.
- **A compromised Target** compromises everything it serves. Protect `target.key` and `ledger.key`.
- **Device IDs travel in the clear.** Anyone watching can see which device connects (no identity hiding). The Target also answers "unknown device" differently from a failed proof, so enrollment status can be probed.
- **Authentication isn't post-quantum.** Suite 3 protects session confidentiality against a future quantum computer; signatures are still Ed25519 / P-256.
- **Denial of service by the network** (dropping traffic) can't be prevented by any protocol. Refused attempts are logged, so a large distributed flood grows the ledger.
- **Enrollment depends on the bundle staying secret** until it's used (single use, 24 hours by default).
- **Not yet implemented:** TPM and secure element anchors, Sign-off and session resumption, signed Merkle ledger heads, attestation.

## Operating a Target safely

- Keep `target.key` and `ledger.key` readable only by the Target's user, and back them up together with `ledger.sqlite`. Without `ledger.key` the stored winding states can't be read and every device must enroll again.
- Deliver each enrollment bundle privately, and only to the device it's for; issue a fresh one per device.
- Run `hum target log --verify` regularly, and treat a `fork detected` event as a security incident: find the copy before releasing the identity.
- Prefer hardware anchors for devices in places where someone could open them, once available.
- For regulated environments, use suite 2 (FIPS-approved algorithms) on a FIPS-validated cryptographic module.
