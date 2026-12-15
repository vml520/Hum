# HUM SECURITY PROTOCOL
## Technical Specification — v0.3.0

**Document Classification:** Public Architecture Brief
**Status:** Pre-release · reference implementation · not yet independently audited
**Domain:** Headless machine-to-machine authentication
**Cryptographic Foundation:** Standard primitives only — HKDF-SHA-256, HMAC-SHA-256, Ed25519 / ECDSA P-256, X25519 / ECDH P-256 / ML-KEM-768, ChaCha20-Poly1305 / AES-256-GCM

---

## 1. PRODUCT IDENTITY

| Field | Value |
|---|---|
| **Product Name** | Hum (Hum Protocol) |
| **Category** | Identity and trust protocol for headless networks |
| **Target Market** | DePIN, Industrial IoT, Autonomous Agent Networks, Edge Compute, M2M fleets |
| **Core Proposition** | Hardware-anchored device identity plus a verifiable authentication history (the *winding*): a copied identity is detected cryptographically, not guessed at by behavior |
| **License** | MIT — free for commercial and non-commercial use |

Hum is an alternative to the trust machinery usually built around headless fleets — certificate authorities, certificate lifecycles, behavioral clone detection — not to cryptography itself. Every primitive it uses is standard and widely reviewed; what is new is how they are put together. (WireGuard is the model: a new protocol, built only from vetted parts.)

---

## 2. THE PROBLEM STATEMENT

Headless, unattended networks are hard to secure with the usual tools:

1. **Key extractability.** Keys kept in software can be copied by anyone who reaches the device's storage.
2. **Cloneability.** A copied key works anywhere, as often as wanted, and nothing in a plain key check notices.
3. **Reactive quarantine.** Clones are usually found by behavioral heuristics — slow, costly, and prone to false positives.
4. **State drift.** Power loss and dropped connections leave devices and servers disagreeing about state, and legitimate devices get locked out.
5. **Operational weight.** Running a certificate authority and rotating certificates is a lot of machinery for a fleet of sensors.

---

## 3. THE CORE IDEA

Hum pairs **possession of a key** with **proof of history**.

- **Identity.** Each device has a key that lives in an *anchor* — ideally secure hardware (TPM 2.0, secure element) where the private key can't be extracted. The device's ID is a hash of its public key.
- **History (the winding).** Every successful authentication turns the device's *winding* once. The winding count `k` goes up by one, and the winding state advances through a one-way function:

  ```
  w(k+1) = HKDF-SHA-256(salt = w(k), ikm = Z, info = "winding advance" ‖ transcript)
  ```

  where `Z` is the fresh secret from that session's key exchange. The state can't be calculated linearly, run backwards, or skipped ahead; computing it requires both the previous state and a secret only the two ends of that session hold. The current state is therefore proof of the device's whole history with the Target.

To authenticate, a device proves both: a **signature** with its identity key, and a **MAC with its current winding state**. If an identity is ever copied, the copy and the original end up with different histories — a **fork** — and the Target sees it the next time either presents its history (§5.9).

*Position vs. count.* The original concept separated a drift-prone *phase* from a conserved integer *winding number*. Hum keeps the count (`k`, conserved and checked exactly) and replaces the continuous phase with a cryptographic state that only moves forward.

---

## 4. ARCHITECTURE

### 4.1 The Source (Incarnate Vessel)
- **Form:** a headless device, VM or service.
- **Anchor:** a software anchor (key file), or a TPM 2.0 anchor (v0.2): the key is generated inside the TPM and never leaves it (§5.10). Secure elements will plug into the same interface (planned, v0.6).
- **Role:** holds its identity key and winding state; proves itself to the Target.
- **Language:** Python reference implementation; a Rust implementation with a C interface is planned (v0.6).

### 4.2 The Target (Disembodied Oracle)
- **Form:** a long-running process with one SQLite ledger; high availability beyond one SQLite file is planned (v0.5).
- **Role:** issues one-time enrollment tokens, verifies Sources, keeps the ledger, opens sessions.
- **State:** SQLite ledger with secrets encrypted at rest; an event log that is both hash-chained and a Merkle tree with Target-signed heads (§5.11).

### 4.3 The Transport
- **v0.1:** TCP with length-prefixed frames. The handshake is transport-independent ("sans-IO"), so any link that delivers messages in order (serial links, message queues, a TLS connection) can carry it.
- **v0.3:** tunnels carry any TCP protocol (MQTT, HTTP, Modbus/TCP ...) over Hum sessions, unchanged (§5.14), and exporters give applications keys bound to a session (§5.13), e.g. a pre-shared key for standard TLS or DTLS. Records must arrive in order, so datagram links (UDP, LoRa radio) and the protocols on them (CoAP, LwM2M, LoRaWAN) are not carried directly; see §12.

---

## 5. TECHNICAL SPECIFICATIONS

### 5.1 Cipher Suites
Fixed per device at enrollment and never negotiated afterwards, so there is nothing to downgrade.

| ID | Name | Key exchange | Session encryption | Notes |
|---|---|---|---|---|
| 1 | `HUM_X25519_CHACHA20POLY1305_SHA256` | X25519 | ChaCha20-Poly1305 | default |
| 2 | `HUM_P256_AES256GCM_SHA256` | ECDH P-256 | AES-256-GCM | only FIPS-approved algorithms |
| 3 | `HUM_X25519MLKEM768_CHACHA20POLY1305_SHA256` | X25519 + ML-KEM-768 (hybrid) | ChaCha20-Poly1305 | post-quantum key exchange |

### 5.2 Identity Key Types
| ID | Algorithm | Typical anchor |
|---|---|---|
| 1 | Ed25519 | software, some secure elements |
| 2 | ECDSA P-256 with SHA-256 | TPM 2.0, most secure elements, HSMs |

### 5.3 Primitives
| Function | Primitive |
|---|---|
| Challenge nonces | 256-bit, OS CSPRNG |
| Key exchange | per suite (§5.1), fresh ephemeral keys every handshake |
| Identity proof | Ed25519 or ECDSA P-256 signature over the transcript |
| Winding proof | HMAC-SHA-256 keyed from the winding state, over the transcript |
| Winding advance | HKDF-SHA-256 (RFC 5869) |
| Session keys | HKDF-SHA-256 over `Z ‖ w(k+1)`, salted with the final transcript hash |
| Session encryption | AEAD per suite; nonce = IV ⊕ sequence number |
| Resumption | HKDF-SHA-256 checkpoint secret; HMAC-SHA-256 binder in place of the device signature |
| Ledger integrity | SHA-256 hash chain over all events, and a Merkle tree (RFC 9162) with Target-signed heads |
| Secrets at rest (Target) | ChaCha20-Poly1305 under a ledger key kept outside the database |

### 5.4 Wire Format
Every message is `"HUM" ‖ version (1) ‖ type (1) ‖ fields`, with a fixed field list per type: exactly one encoding per message. Field kinds: `u8`, `u64` (big-endian), fixed-length bytes, `var` (2-byte length, ≤ 2048), `blob` (4-byte length, ≤ 64 KiB + 16). Parsing is strict: wrong magic or version, unknown type, truncation or trailing bytes are all rejected.

| Type | Message | Fields |
|---|---|---|
| 1 | ENROLL_HELLO | suite, key_type, device_pub, token_id (16), eph, nonce (32) |
| 2 | HELLO | suite, device_id (16), eph, nonce (32) |
| 3 | CHALLENGE | eph, nonce (32), sig |
| 4 | ENROLL_PROOF | sig, mac (32) |
| 5 | PROOF | k (u64), flags (u8), sig, mac (32) |
| 6 | ACK (State Acknowledgment) | k (u64), sig |
| 7 | REJECT | code: 1 = try later (rate limited), 2 = denied — deliberately uninformative |
| 8 | RECORD | seq (u64), data (AEAD ciphertext) |
| 9 | RESUME | suite, device_id (16), ticket (16), eph, nonce (32) |
| 10 | RESUME_PROOF | k (u64), flags (u8), binder (32), mac (32) |
| 11 | CHECKPOINT (Checkpoint Token, sent inside the session) | ticket (16), k (u64), expires (u64, Unix seconds), sig |
| 12 | SUCCESSION_PROOF (in place of ENROLL_PROOF) | sig, mac (32), prev_key_type (u8), prev_pub, prev_sig |

Inside the encrypted channel each record's plaintext starts with a type byte: 0 data, 1 close, 2 Sign-off request (device → Target), 3 checkpoint (Target → device), 4 end of data (a half-close: the sender will send no more data; the other direction stays open), 5 open (the service a tunnel session is for, as UTF-8; §5.14).

PROOF flag bit 0 = **RETRY**: "my last attempt from this winding state was never acknowledged."

### 5.5 Transcript and Signatures
Both sides hash every handshake message, in order, into a running transcript (`TH = SHA-256(TH ‖ len ‖ message)`, starting from a label that separates enrollment from a session). Every signature and MAC covers the transcript, binding it to this conversation's ephemeral keys, nonces, suite and identities. Signed data is prefixed with a role label (`target challenge`, `device proof`, `device enrollment`, `device succession`, `target ack`, `target checkpoint`, `ledger head`), so a signature made for one step can't be used at another. In PROOF the MAC is computed first and the signature then covers it, so nobody can alter the MAC (or the flags or count) in transit without breaking the signature.

### 5.6 Key Schedule
```
Z          = key-exchange secret (X25519 / ECDH; hybrid: X25519 ‖ ML-KEM shared secret)
mac        = HMAC(HKDF(w(k), "winding proof"), TH_mac)
w(0)       = HKDF(salt = token, ikm = Z, "enrollment winding" ‖ TH3)           (enrollment)
w(k+1)     = HKDF(salt = w(k),  ikm = Z, "winding advance" ‖ TH3)              (session)
keys, IVs  = HKDF(salt = TH4, ikm = Z ‖ w_new, "session keys", 88 bytes)
rms        = HKDF(salt = TH4, ikm = Z ‖ w_new, "resumption master")          (every session; never used to encrypt)
cs         = HKDF(salt = ticket, ikm = rms, "checkpoint secret")              (Sign-off)
binder     = HMAC(HKDF(cs, "resumption binder"), TH_bind)                     (resumption)
ems        = HKDF(salt = TH4, ikm = Z ‖ w_new, "exporter master")            (every session; never used to encrypt)
export     = HKDF(HKDF(ems, "exporter " ‖ label), "exporter output " ‖ u16 L ‖ SHA-256(context), L)
```
`TH3` is the transcript after the proof, `TH4` after the acknowledgment. Every HKDF `info` is prefixed with `hum/1`. The checkpoint secret `cs` is derived independently at both ends and never sent. In RESUME_PROOF, as in PROOF, the winding MAC is computed first and the binder (`TH_bind`) covers it.

### 5.7 Protocol Flow
```
┌─────────────────────────────────────────────────────────────┐
│ ENROLLMENT (once per device)                                │
│  Operator: Target issues a one-time bundle (Target public   │
│    key + token, 24 h default) delivered to the device       │
│    privately                                                │
│  1. Source → Target: ENROLL_HELLO (suite, device key,       │
│     token id, key share, nonce)                             │
│  2. Target → Source: CHALLENGE, signed by the Target        │
│     (the device checks it against the pinned key)           │
│  3. Source → Target: ENROLL_PROOF (device signature +       │
│     token MAC)                                              │
│  4. Target → Source: ACK k = 0. Both now hold w(0).         │
└─────────────────────────────────────────────────────────────┘
                              ↓
┌─────────────────────────────────────────────────────────────┐
│ SESSION (every connection)                                  │
│  1. Source → Target: HELLO (device ID, key share, nonce)    │
│  2. Target → Source: CHALLENGE (key share, nonce,           │
│     Target signature) — impostor Targets stop here          │
│  3. Source → Target: PROOF (k, flags, device signature,     │
│     winding MAC)                                            │
│  4. Target: verifies the signature, then the winding (§5.9) │
│  5. Target → Source: State Acknowledgment (new k, signed)   │
│     — the sync anchor; both sides advance to w(k+1)         │
│  6. Encrypted channel (RECORDs)                             │
└─────────────────────────────────────────────────────────────┘
                              ↓
┌─────────────────────────────────────────────────────────────┐
│ SIGN-OFF (optional, at the end of a session)                │
│  1. Source → Target (encrypted): Sign-off request           │
│  2. Target: stores the checkpoint secret (one per device),  │
│     logs "signed off"; the device shows as suspended        │
│  3. Target → Source (encrypted): CHECKPOINT (ticket, k,     │
│     expiry), signed by the Target over the session's TH4    │
└─────────────────────────────────────────────────────────────┘
                              ↓
┌─────────────────────────────────────────────────────────────┐
│ RESUMPTION (instead of a SESSION, while the token is valid) │
│  1. Source → Target: RESUME (device ID, ticket, key share,  │
│     nonce)                                                  │
│  2. Target → Source: CHALLENGE, signed by the Target        │
│  3. Source → Target: RESUME_PROOF (k, flags, binder,        │
│     winding MAC) — no device signature                      │
│  4. Target → Source: State Acknowledgment (k+1, signed).    │
│     The token is used up; the winding turns as usual        │
└─────────────────────────────────────────────────────────────┘
```

### 5.8 Device Rules
1. Pin the Target's public key from the bundle; refuse any CHALLENGE or ACK it didn't sign.
2. Before sending a PROOF, save that an attempt is pending; send RETRY if one already was.
3. Save the new winding (and clear "pending") only after a valid signed ACK, atomically, before using the session.
4. Run one handshake at a time (a lock on the device directory), and re-read the saved state under that lock before starting: overlapping handshakes, or a second process acting on a stale copy of the winding, would make the genuine device look like a fork.
5. Keep a Checkpoint Token only where the identity key is no better protected: beside the key file with a software anchor, in memory only with a TPM anchor (on disk it would let a copy of the files authenticate without the TPM). Drop it after any new winding state is saved, and when the Target declines it; then authenticate in full.

### 5.9 Target Winding Rules
The ledger keeps each device's current winding `(k, w)` and the previous one. A PROOF is checked only after its signature verifies against the enrolled key.

| Presented | Outcome |
|---|---|
| current `k`, valid MAC | accepted; winding advances |
| previous `k`, valid MAC, **RETRY** set | accepted once more from the previous state (lost acknowledgment / power loss) |
| previous `k` without RETRY | **fork** — an honest device that never tried from that state didn't advance it; someone else did |
| anything else | **fork** |
| invalid signature | refused (counted for rate limiting); never a fork, so nobody can get a device quarantined without its key |

A fork quarantines the identity: both copies are refused until an operator releases it and the device enrolls again with a new token. The Target can tell that a copy exists, not which device is genuine.

**Resumption.** RESUME is answered only if the device is active, its one stored checkpoint has that ticket, has not expired (24 h by default), and was issued at the device's current winding count; otherwise it is refused, and the device falls back to a full session. In RESUME_PROOF the binder is checked first: an invalid binder is refused (counted for rate limiting), never a fork. With a valid binder only the current `k` with a valid winding MAC is accepted, because a checkpoint holder with any other history is a copy: a **fork**. Accepting uses up the checkpoint. Any other session, a fork, a release or a re-enrollment also deletes it.

### 5.10 Anchors
An anchor holds an identity key and signs on request; nothing else in Hum ever sees the private key. Devices and Targets can use either kind.

| Anchor | Key | File | Can the identity be copied? |
|---|---|---|---|
| Software | Ed25519 or ECDSA P-256 | `device.key` / `target.key` (PKCS#8, mode 0600) | Yes, by anyone who can read the file; the winding then detects the copy (§5.9) |
| TPM 2.0 (v0.2) | ECDSA P-256 | `device.tpmkey` / `target.tpmkey` | No: the file holds a blob that only the TPM that made it can load |

**The TPM 2.0 anchor:**
- **Key.** Created with `TPM2_Create` from a fixed template: ECC NIST P-256, nameAlg SHA-256, scheme ECDSA with SHA-256, attributes `fixedTPM | fixedParent | sensitiveDataOrigin | userWithAuth | noDA | sign`, with an empty authorization value and no policy. The TPM generates the private key and will never export it. Hum stores the key's public area and the private area the TPM encrypted for itself, and refuses to use any key whose attributes differ.
- **Parent.** By default, a storage key re-derived with `TPM2_CreatePrimary` from the TPM's owner hierarchy whenever it's needed (ECC P-256, AES-128-CFB, `restricted | decrypt | fixedTPM | fixedParent | sensitiveDataOrigin | userWithAuth | noDA`). It comes out the same every time on the same TPM and exists on no other. A persistent storage key (e.g. handle `0x81000001`) can be used instead, which needs no owner authorization.
- **Signing.** Hum hashes the data to be signed with SHA-256, loads the key, and calls `TPM2_Sign` (ECDSA, SHA-256, null ticket). Every signature is verified against the public key before use, and every transient object is flushed afterwards.
- **Interface.** A small command client (`hum/tpm.py`, standard library only) sends TPM 2.0 commands through the Linux kernel's resource manager (`/dev/tpmrm0`), or to the swtpm software TPM over TCP or a Unix socket. No secret crosses the interface (empty authorization, signing only), so commands use a password session without parameter encryption.
- **Limits.** The Target can't yet verify that a device's key really is in a TPM: that needs attestation (planned, v0.6). Clearing the TPM destroys its owner hierarchy seed and with it the identity, so the device must enroll again. swtpm keeps its state in a file, so a copied swtpm state copies the "TPM": it is for testing only.

### 5.11 Ledger: Merkle Tree and Signed Heads
Every ledger event is a leaf of a Merkle tree built exactly as in Certificate Transparency (RFC 9162 §2.1): leaf hash `SHA-256(0x00 ‖ leaf)`, node hash `SHA-256(0x01 ‖ left ‖ right)`, where a leaf is `"hum/1 event " ‖ JSON[seq, time, device, kind, detail]`. The tests check the construction against CT's reference vectors.

- **Signed heads.** `hum target head` signs `sig_input("ledger head", size ‖ timestamp ‖ root)` with the Target's identity key, the same key every device has pinned.
- **Inclusion proofs** (`hum target prove DIR SEQ`) show that one event is in the log under a signed head, in log₂(n) hashes.
- **Consistency proofs** (`hum target head --since OLD.json`) show that the current log extends an earlier head: nothing was edited, reordered or removed.
- **Auditing** (`hum audit FILE --key TARGET_KEY [--previous OLD.json]`) checks heads and proofs with nothing but the Target's public key.

The hash chain and Merkle tree make the ledger self-checking (`hum target log --verify`). Signed heads kept *outside* the Target are what make history unchangeable: whoever holds the Target's keys could rebuild a consistent ledger, but not one that extends a head an auditor already holds.

### 5.12 Change of Owner
A device that changes hands always gets a brand-new identity key, generated on the device as it enrolls with the new owner, so the previous owner never sees it. What carries over is the device's verifiable history.

1. **The previous owner closes the identity:** `hum target transfer`. The device's status becomes `transferred` (refused from then on) and a `transferred` event is logged with the device's public key, its status at that moment, its winding count, first and last seen, and a count of every kind of event (sessions, resumptions, refusals, forks, enrollments). The output, a **history certificate**, is that event plus a signed Merkle head and its inclusion proof (§5.11).
2. **The device enrolls with the new owner, replacing the old identity:** `hum source enroll NEW_DIR BUNDLE --replaces OLD_DIR`. ENROLL_PROOF becomes SUCCESSION_PROOF. The token MAC is computed first; then the **old** key signs `sig_input("device succession", TH_prev)`, a transcript that already holds the new public key (from ENROLL_HELLO), the token MAC and the old public key; then the **new** key signs everything, including the old key's signature. The Target verifies all three and records the link. The old key is then destroyed on the device (overwritten and deleted; for a TPM anchor, its key blob).
3. **The new owner attaches the history:** `hum target import-history DIR DEVICE_ID FILE --key PREVIOUS_TARGET_KEY`. It is accepted only if the head's signature verifies under the previous owner's Target key (obtained from them directly), the event is in that signed log, it is a `transferred` event whose key matches its device ID, and that key is exactly the one this device proved it held in step 2. It is logged as `history imported`.

The same succession within one owner is **key rotation**: if the replaced identity is active in the same ledger, it is released ("replaced by …") as the new one enrolls.

What a history certificate proves: that the previous owner's Target recorded this history for this key in its append-only log (auditable against heads others hold, §5.11), and that the device now enrolling held that key. It cannot prove the previous owner logged everything truthfully; that remains their signed statement. With a software anchor the succession proves possession of the old key file; with a TPM anchor, of the old key in that TPM.

### 5.13 Exporters
`Session.export(label, context, length)` (and `Channel.export`) gives the application keying material that both ends of a session compute identically and nobody else can, following the design of TLS 1.3 exporters (RFC 8446 §7.5). The label (1–255 bytes) names the purpose, the context binds the output to anything else, and the length (1–8,160 bytes) is part of the derivation, so outputs for different labels, contexts or lengths are independent, and none reveals the session's own keys. Resumed sessions export too.

Uses: a pre-shared key for standard TLS or DTLS (the device and the server then use an unmodified TLS stack), a key for data at rest, or a value that binds an application token to this authenticated session.

### 5.14 Tunnels
A tunnel carries a TCP connection over a Hum session, the way stunnel carries one over TLS; neither the client nor the server changes.

- **Device side** (`hum source tunnel DIR [HOST:]PORT[=NAME]`): listens on local ports, loopback by default. Each accepted connection opens its own Hum session (resumed from a Checkpoint Token when the device holds one), sends an *open* record naming the service, then copies bytes both ways. When both directions have ended it signs off, so the next connection resumes. One process takes handshakes one at a time and keeps tokens between connections (in memory for TPM devices); a connection that arrives while another is signing off waits for it briefly (up to 0.5 s) so it can resume.
- **Target side** (`hum target serve DIR --forward [NAME=]HOST:PORT`): an authenticated session whose first record is *open* is connected to the named TCP service (a forward without a name is the default); an unknown name, or any other first record, closes the session. With `--proxy-protocol` the Target first sends a PROXY protocol v2 header (the HAProxy standard): the device's network address and port, the Target's, and the device ID in hex in the `PP2_TYPE_UNIQUE_ID` (0x05) field.
- **Permissions:** the Target forwards a session only to a service its device has been granted; otherwise it logs `service refused` and closes the session. An enrollment token names the services its device starts with (`hum target token --service NAME`, repeatable); `hum target grant` and `hum target revoke` change them, from the device's next connection. A grant of `*` covers every service, and the default service (a forward without a name) is the empty name. A key rotation (§5.12) keeps the replaced identity's services; any other enrollment, including re-enrollment after a release, starts from its token's. Grants and revocations are ledger events (`services granted`, `services revoked`). In a ledger created before permissions existed, every device and every unused token keeps every service, and one `services granted` event per device records it.
- **Ending:** an end-of-TCP-data becomes an *end of data* record and is passed on as a half-close (`shutdown(SHUT_WR)`). Once one direction has ended, the other may stay silent for at most the close timeout (30 s) before the connection is closed. A connection with no traffic in either direction for the idle timeout (default 600 s; 0 for never) is closed. An error on either side closes both.

Only enrolled, active devices reach a service, and only the services granted to them; each tunnel connection is a session in the ledger, and clones are caught as for any session. Two limits follow from the design: any program that can reach the device's listening port uses the device's identity, and the service must be reachable only through the Target, or the tunnel can be bypassed.

---

## 6. SECURITY PROPERTIES

"Tested" means the reference implementation has an automated test that attacks it (`tests/`).

| Threat | Mitigation | Status |
|---|---|---|
| **Key extraction** | Hardware anchors keep the private key non-exportable | TPM 2.0 anchor tested against swtpm: a copied key file can't sign with any other TPM. Secure elements planned (v0.6); a software anchor can be copied |
| **Device cloning** | Two histories for one identity are detected as a fork and quarantined | Tested: every ordering of original and clone, restored backups, a clone lying about a retry |
| **Replay** | Fresh ephemeral keys and nonces; proofs bound to the transcript | Tested |
| **Man-in-the-middle** | Both sides sign the transcript including both key shares | Tested: substituted shares in either direction |
| **Impostor Target** | Pinned Target key; the device proves nothing to an unsigned challenge | Tested |
| **Impostor device** | Signature by the enrolled key; device ID = hash of the key | Tested |
| **State desync** | One-step recovery with the signed RETRY flag | Tested: lost ACKs, repeated loss, crash before saving |
| **Rollback** | Signed State Acknowledgments and Checkpoint Tokens; old states are forks | Tested |
| **Resumption abuse** | Checkpoint Tokens are single-use, expire, are bound to the winding count and revoked by any other session; the Target still signs; fresh key exchange; a token holder with another history is a fork | Tested: reuse, expiry, revocation, forged or misplaced tokens, altered binders, clones resuming first or second, ticket guessing |
| **Ownership transfer abuse** | Succession proofs signed by the old and the new key; history certificates checked against the previous owner's signed log and bound to the key the device proved it held | Tested: forged and altered certificates, a history attached to another identity, claiming a predecessor without its key, reused or altered succession signatures |
| **Unauthorized use of tunneled services** | Each tunnel connection is a full or resumed session; only active devices are forwarded, and only to services granted to them | Tested: a released device, a session that names no service, and a device asking for a service it wasn't granted never reach the service |
| **Ledger rewriting** | Hash chain, Merkle tree, Target-signed heads kept by auditors, consistency proofs | Tested: edited and deleted events; an operator rewriting history with the real keys is exposed by an earlier head |
| **Tampering** | Strict parsing, signatures, AEAD | Tested: every message, bit by bit; fuzzing |
| **Downgrade** | Suite fixed at enrollment; version byte fixed | Tested |
| **Lockout by an attacker** | Failures limited per network address, never per device ID; altered proofs can't trigger quarantine | Tested |
| **Eavesdropping, later key theft** | Ephemeral key exchange gives forward secrecy | By construction |
| **Quantum attacker recording traffic** | Suite 3 hybrid key exchange (ML-KEM-768) | Session confidentiality only; authentication is still classical |
| **Compromised Target** | — | Out of scope: the Target is trusted |
| **Compromised device while running** | Measured-boot attestation planned (v0.6) | Not covered yet |

See `SECURITY.md` for the full threat model and limitations.

---

## 7. QUARANTINE MODEL

**Cryptographic exclusion.** A party without the enrolled key can't produce a valid proof; a party with a different history produces a fork. No blacklist is needed for either.

**Fork quarantine.** Automatic and deterministic (§5.9). Logged with the presented and expected winding counts.

**Administrative controls (layered defense):**
- Rate limiting per network address (default 10 failures / 60 s → 5-minute cooldown).
- Release and re-enrollment by an operator (`hum target release`, then a new token).
- Tunnel services per device (`hum target grant`, `hum target revoke`).
- Forensic log of every enrollment, session, sign-off, resumption, refusal, fork, release, transfer, history import, and grant, revocation or refusal of a tunnel service, hash-chained and in a Merkle tree, so edits are detectable (`hum target log --verify`) and provable to outsiders through signed heads (`hum target head`, `hum audit`).

---

## 8. INTEGRATION SURFACE

| Component | Status |
|---|---|
| `hum` Python package (Source + Target, sans-IO handshake, asyncio TCP) | **v0.1** |
| `hum` CLI — `target init / token / serve / devices / log / release / grant / revoke / head / prove / transfer / import-history`, `source enroll / send / tunnel / status`, `tpm check`, `audit` | **v0.1–v0.4** |
| TPM 2.0 anchor (tested against swtpm), `--anchor tpm`, `hum tpm check` | **v0.2** |
| Sign-off with Checkpoint Tokens and resumption | **v0.2** |
| Merkle ledger with signed heads, inclusion and consistency proofs, offline audit | **v0.2** |
| Change of owner: history certificates and succession proofs (`target transfer`, `target import-history`, `source enroll --replaces`); key rotation | **v0.3** |
| Tunnels for TCP protocols (MQTT, HTTP, Modbus/TCP ...), named services, PROXY protocol v2 (tested with mosquitto and HTTP) | **v0.3** |
| Exporters: application keys bound to a session (e.g. a TLS/DTLS pre-shared key) | **v0.3** |
| Per-device permissions for tunnel services (`target token --service`, `target grant / revoke`) | **v0.4** |
| Structured logging, metrics (e.g. Prometheus), health check | planned (v0.5) |
| Rust implementation with a C interface for embedded devices | planned (v0.6) |
| Secure element anchors (e.g. ATECC608, SE050), TPM attestation | planned (v0.6) |
| Target daemon API (REST/gRPC) | planned (v0.7) |
| Sentinel dashboard: fleet view, fork and drift alerts, log export | planned (v0.7) |

---

## 9. PERFORMANCE CHARACTERISTICS

Measured at v0.2 with the Python reference implementation (Python 3.12, Intel Core i5-8257U at 1.4 GHz, macOS 15.8), both sides in one process, including durable ledger writes; medians of 40 runs, all in one sitting (absolute times vary with machine load). v0.3 left these handshake messages unchanged and adds one key derivation per session:

| Device anchor, suite | Full session | Resumed session | Bytes, full / resumed (4 handshake messages) |
|---|---|---|---|
| software Ed25519, 1 (X25519) | ≈ 5.3 ms | ≈ 5.2 ms | ≈ 416 / 398 |
| software Ed25519, 2 (P-256) | ≈ 5.6 ms | ≈ 5.5 ms | ≈ 482 / 464 |
| software Ed25519, 3 (hybrid post-quantum) | ≈ 6.0 ms | ≈ 5.8 ms | ≈ 2,688 / 2,670 |
| TPM 2.0 on swtpm, 1 (X25519) | ≈ 8.5 ms | ≈ 5.0 ms | ≈ 423 / 398 |

Resumption removes exactly one thing, the device's signature, so it matters in proportion to how slowly the anchor signs. With a software key that is nothing; on swtpm one TPM signature (load, sign, flush) takes ≈ 1.5 ms plus round trips; a discrete TPM typically takes tens of milliseconds or more, and a microcontroller doing ECC in software far longer. The State Acknowledgment is 79–87 bytes. Targets for microcontrollers (e.g. Cortex-M4) apply to the planned C implementation and have not been measured.

---

## 10. DEPLOYMENT MODELS

| Model | Description |
|---|---|
| **Hosted** | A provider runs the Target; operators manage Sources |
| **On-Premise** | The Target runs in the operator's own infrastructure |
| **Air-Gapped** | Fully offline; Hum needs no outside service |
| **Hybrid** | Hosted Target with an on-premise ledger replica (planned, with high availability in v0.5) |

---

## 11. STANDARDS

- **Suite 2** uses only FIPS-approved algorithms (ECDH P-256, ECDSA P-256, AES-256-GCM, HKDF and HMAC with SHA-256). FIPS 140-3 validation applies to the cryptographic module, so regulated deployments should run on a validated module or hardware.
- **Suite 3** adds ML-KEM-768 (FIPS 203) in a hybrid with X25519, as is being adopted for TLS.
- Ed25519 is included in FIPS 186-5; X25519 and ChaCha20-Poly1305 are not FIPS-approved.
- Organizational certifications (SOC 2, ISO 27001) and industrial standards (IEC 62443) apply to whoever builds and operates a system with Hum, not to the protocol itself.

---

## 12. ROADMAP

**v0.1** — Python reference implementation: enrollment, sessions, winding with fork detection and recovery, three cipher suites, ledger, CLI, attack tests
**v0.2** — TPM 2.0 anchor; Sign-off with Checkpoint Tokens and resumption; Merkle ledger with signed heads and offline audit
**v0.3 (current)** — Change of owner with history certificates; tunnels for TCP protocols (MQTT, HTTP, Modbus/TCP) with named services and PROXY protocol v2; exporters

Planned, in order:

**v0.4 — Releases and project basics.** Published on PyPI through an automated, signed release (trusted publishing, build provenance); a CHANGELOG and a compatibility policy for the wire format; published test vectors so other implementations can check themselves; fuzzing of the message decoder; linting and type checking in CI, with type hints shipped for library users; dependency scanning; a code of conduct, review and release steps in CONTRIBUTING, and an API reference. Already in the repository: per-device permissions for tunnel services (§5.14).

**v0.5 — Operating a Target.** Backup and restore of the ledger that doesn't turn every device into an apparent fork (a restored ledger is behind the devices' windings); Target key rotation and recovery after compromise; high availability beyond one SQLite file; structured logging, metrics and a health check; a config file, a systemd unit and a container image; key update within long sessions.

**v0.6 — Devices and constrained networks.** A Rust device implementation with a C interface for microcontrollers; Hum identity paired with the standards built for constrained networks (EDHOC/OSCORE or DTLS) for CoAP and LwM2M over UDP and for low-power radio networks such as LoRaWAN, with Hum providing identity, history and change of owner; reverse tunnels for services on the device (e.g. a Modbus server reached from a central master); device attestation (TPM quotes); secure element anchors (e.g. ATECC608, SE050).

**v0.7 — Fleet tools.** A Target daemon API (REST/gRPC) and the Sentinel dashboard: fleet view, fork and drift alerts, log export.

**v1.0** — An independent security audit and a formal model of the handshake (e.g. Tamarin or ProVerif) before Hum is recommended for production; wire format frozen.

---

## 13. RESOURCES

- **Repository:** `github.com/vml520/Hum`
- **Overview and quick start:** `README.md`
- **Threat model and vulnerability reporting:** `SECURITY.md`
- **Documentation rules and release checklist:** `CONTRIBUTING.md`

---

### A Note on the Name

"Hum" is retained from the original calendar-coherence engine as an homage to the protocol's conceptual origin: the recognition that recurring structures on a circle carry a history — a *hum* — that can be counted and verified. The calendar was the first circle. In the protocol, every authentication is one more turn, and the turns are the proof.

---

*This specification is a living document. The cryptography is standard; the engineering evolves.*
