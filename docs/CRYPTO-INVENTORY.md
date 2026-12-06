# Cryptographic inventory

**Project:** `ephemera`
**Version:** 0.2
**Status:** Not normative. Sections 2 to 5 are the audit as taken at commit `212ed77` (2026-09-07) and are kept as a record. Section 0 tracks what has changed since.
**Companion documents:** `PROTOCOL.md` v0.3 (`§`), `THREAT-MODEL.md` v0.3 (`G-*`, `T-*`, `TA-*`, `ADV-*`, `R-*`).

Every change proposed here lands in `PROTOCOL.md` and `THREAT-MODEL.md` first, then in code. This document records where cryptography is used today, how each piece holds up against a cryptographically relevant quantum computer (CRQC), and what to do about it.

---

## 0. Status since the audit

ADR-001 (§6) is **accepted and implemented** in `2a94f0b`: PQXDH with ML-KEM-768, no classical fallback, cross-checked against a second ML-KEM implementation.

| Finding | Status | Where |
|---|---|---|
| F-1 DH buffers reallocate and strand key material | Fixed. `agree()` returns a zeroising value and the IKM buffer is allocated once at its maximum size | `28b8dbc` |
| F-2 Non-strict Ed25519 verification | Fixed. `verify_strict` everywhere; weak keys rejected at registration | `28b8dbc` |
| F-3 Ratchet DH skips the all-zero check | Fixed. Every DH goes through `agree()` | `28b8dbc` |
| F-4 `ephemera_auth_v1` missing from the spec | Fixed. In PROTOCOL.md §10.1; one server constant per context string | `28b8dbc` |
| F-5 No CI behind T-20 | Fixed. fmt, clippy, tests, cargo-deny and cargo-audit block every push; a web job builds the wasm32 client and runs the SFrame worker tests | `28b8dbc`, `28664f8` |
| F-6 AES-GCM in TA-3 with no consumer | Resolved. Now used for client state at rest (PROTOCOL.md §14.2) and SFrame call media (§13) | `28664f8` |
| F-7 `subtle` declared, never used | Fixed. Removed | `28b8dbc` |
| F-8 `mint.rs` writes plaintext keys | Fixed. Header warning; dev only | `28b8dbc` |
| F-9 Database TLS lacks the hybrid group | Open. Local link; revisit when Postgres leaves the host | |
| F-10 The cargo-deny job had failed on every push since it was added: rustls (four advisories, including a ServerHello downgrade to classical key exchange), rustls-webpki, webpki-roots, tokio, url, quick-xml, a yanked crate, and policy errors for our own unlicensed crates. T-20 calls the check blocking, but nothing enforced that | Fixed. Patched versions throughout (object_store 0.12 to 0.14 for quick-xml); crates marked `publish = false`. Two exceptions, each with its reason in `deny.toml`: curve25519-dalek's AVX-512 bug (backend not compiled on stable or wasm32), since retired by moving to curve25519-dalek 5, and chrono being unmaintained (required by sqlx and object_store). cargo-audit, which reads the lockfile rather than the build graph, also needs `rsa` and `libsqlite3-sys` excepted: sqlx lists its MySQL and SQLite back ends in `Cargo.lock`, but `cargo tree` with every feature and target shows neither is ever compiled (`.cargo/audit.toml`). Branch protection is still needed for "blocking" to be true | this branch |
| F-11 The responder in PQXDH never verified that `ik_dh_a` was bound to `ik_sig_a`, so a relay could pair a victim's real signing key with its own X25519 key and impersonate them, with safety numbers matching (THREAT-MODEL.md T-27) | Fixed. Binding signature in every `PreKeyEnvelope`, verified first; wire version 0x03; regression test reproduces the attack | this branch |

A correction to §5.1 below. Step 3 says every ratchet step falls to a recording adversary with a quantum computer because ratchet public keys are visible. That was true of the classical X3DH design audited here and stopped being true with ADR-001: every root key is derived from the previous one, starting from the PQXDH secret, so recovering every X25519 output still yields no root key without the first, which ML-KEM protects. Header encryption was later justified on that basis by mistake; its real value is metadata, alongside sealed sender (THREAT-MODEL.md §12, O-1 entry).

Library changes since the audit:

- **curve25519-dalek 4.1.3 → 5.1.0**, with x25519-dalek 2 → 3 and ed25519-dalek 2 → 3, retiring RUSTSEC-2026-0620. Checked against RFC 7748 and RFC 8032 §7.1 vectors added before the upgrade and passing unchanged after it, plus the strict-verification edge cases F-2 depends on (PROTOCOL.md §11, items 2c and 2d). Key generation now draws 32 bytes from `OsRng` into a zeroising buffer and builds keys from them (`keys::random32`), which is what the dalek generators do internally, so the protocol's RNG no longer depends on dalek's `rand_core` version. Key and signature encodings are unchanged, so stored state and published keys stay valid.

Primitives added since the audit:

| Primitive | Crate | Used in | Quantum |
|---|---|---|---|
| ML-KEM-768 | `libcrux-ml-kem` 0.0.12 | PQXDH (§4) | Holds |
| AES-256-GCM | WebCrypto, non-extractable key | Client state and history at rest (§14.2) | Holds |
| AES-128-GCM, SFrame 0x0004 | WebCrypto in the media worker; key schedule in `core/sframe.rs` | Call media (§13) | Holds as a cipher. The call secret travels inside the ratchet, so media is as HNDL-exposed as the session (R-6) |
| HMAC-SHA-1 | `hmac` + `sha1` | TURN REST credentials (T-16) | Holds. Authenticates relay use only; protects no content |
| SHA-512 | `sha2` | Safety numbers (§9), now implemented | Holds |
| XChaCha20-Poly1305, header keys from `KDF_RK` (96-byte output) and from `SK` | `chacha20poly1305`, `hkdf` | Encrypted ratchet headers (PROTOCOL.md §5.8) | Holds; header keys descend from the PQXDH secret |
| XChaCha20-Poly1305 under `k_seal = HKDF(DH2 ‖ DH3 [‖ DH4] ‖ SS)` | `chacha20poly1305`, `hkdf` | Sealed sender block of first messages (§15.4) | **Holds** for recorded traffic: `SS` comes from ML-KEM, so a recording cannot reveal who sent a first message |
| Ed25519 relay certificate key | `ed25519-dalek`; seed in the relay database | Sender certificates (§15.2, §15.3) | Signature only, no confidentiality to harvest. A forged certificate cannot pair someone's identity with another agreement key, because the sender's own binding signature is also required (T-28) |
| TLS 1.2 and 1.3, ECDHE with AEAD only, for TURN (`turns:` on 5349) | coturn 4.6.3's OpenSSL; certificate shared with Caddy | TURN exchange for callers behind UDP-blocking networks (§13.5) | X25519 or P-256 key exchange, so **HNDL** for what it carries: an opaque, expired TURN username and relay addresses. The media inside stays protected by SFrame keys from the ratchet |
| TLS 1.3, X25519MLKEM768 preferred | Caddy 2.11.3 (Go `crypto/tls`) | Browser to relay (§14.3). Replaces the "not started" row in §2 | **Holds** for clients that offer the hybrid group, verified with a hybrid-only handshake and from Chromium. Clients offering only X25519 remain HNDL for metadata |

---

## 1. Purpose and method

An inventory answers four questions for every use of cryptography in the system:

1. What primitive, from which crate, at which locked version?
2. What does it protect, and how long does the key live?
3. Does the code match the specification?
4. What happens to it when a CRQC exists?

Method: every `.rs`, `.toml`, `.sql` and `.md` file at `212ed77` was read. `Cargo.lock` supplied versions. `cargo test -p ephemera-core -p ephemera-wire` was run: 34 tests pass (11 unit, 10 conformance, 4 vectors, 9 wire).

### 1.1 Quantum exposure labels

| Label | Meaning |
|---|---|
| **HNDL** | Harvest now, decrypt later. Shor's algorithm breaks it, and traffic recorded *today* becomes readable once a CRQC exists. The urgent category. |
| **Live** | Shor's algorithm breaks it, but the attacker needs a CRQC *at the time of attack*. Forgery and impersonation, not retroactive decryption. |
| **Holds** | Symmetric or hash-based at 256-bit key or output size. Grover's algorithm leaves ample margin. No change needed. |

---

## 2. Primitives and libraries

| Primitive | Crate (locked) | Used in | Status in code | Quantum |
|---|---|---|---|---|
| Ed25519 | `ed25519-dalek` 2.2.0 | `core/keys.rs`, `server/auth.rs`, `server/routes/accounts.rs` | Implemented | **Live** |
| X25519 | `x25519-dalek` 2.0.1 (`curve25519-dalek` 4.1.3) | `core/x3dh.rs`, `core/ratchet.rs` | Implemented | **HNDL** |
| HKDF-SHA-256 | `hkdf` 0.12.4 | `core/kdf.rs`, `core/x3dh.rs` | Implemented | Holds |
| HMAC-SHA-256 | `hmac` 0.12.1 | `core/kdf.rs` | Implemented | Holds |
| XChaCha20-Poly1305 | `chacha20poly1305` 0.10.1 | `core/ratchet.rs`, attachments (§7.1) | Messages implemented, attachments spec only | Holds |
| SHA-256 | `sha2` 0.10.9 | Inside HKDF/HMAC, token hashes (§10.2), `ct_digest` (§7.1) | HKDF/HMAC only | Holds |
| SHA-512 | `sha2` 0.10.9 | Safety numbers (§9) | Spec only | Holds |
| CSPRNG | `rand_core` 0.6.4 `OsRng`, `getrandom` 0.2.17 | All key generation, challenge nonces | Implemented | n/a |
| Zeroisation | `zeroize` 1.9.0 | Key wrapper types | Implemented, with gaps (F-1) | n/a |
| Constant-time ops | `subtle` 2.6.1 | Declared in `ephemera-core/Cargo.toml` | **Not imported anywhere** | n/a |
| TLS (relay → Postgres) | `rustls` 0.23.43 with `ring` 0.17.14, via `sqlx` | `server` database pool | Implemented | **HNDL** (local link) |
| TLS (client → relay) | Not in repo, reverse proxy not yet chosen | TA-5 | Not started | **HNDL** for metadata |
| AES-GCM | None | Named in TA-3 only | No consumer (F-6) | Holds |
| SFrame (RFC 9605) | None | Calls, T-15, O-3 | Phase 5 | Inherits ratchet |
| HMAC TURN credentials | None | T-16 | Phase 5 | Holds |

---

## 3. Key and secret inventory

### 3.1 Long-term and medium-term keys

| Key | Type | Lifetime | Private half lives | Public half seen by | Protects | Quantum |
|---|---|---|---|---|---|---|
| `IK_sig` | Ed25519 | Permanent. No rotation, no recovery (§10.1, NG-6) | Client keystore (TA-2). Dev: plaintext `<name>.sign.key` from `examples/mint.rs` | Relay DB, every `PreKeyEnvelope`, every bundle | Identity, relay auth, signs `IK_dh` and `SPK` | **Live** |
| `IK_dh` | X25519 | Permanent | Client keystore | Relay DB, every `PreKeyEnvelope` | DH1, DH2 | **HNDL** |
| `SPK` | X25519, signed | ~1 week, previous kept 7 days (§3.2) | Client | Relay DB, bundles | DH1, DH3, responder's first ratchet key | **HNDL** |
| `OPK_n` | X25519, unsigned | One use | Client, deleted on use | Relay DB until issued | DH4, initial forward secrecy | **HNDL** |

### 3.2 Session keys

| Key | Type | Lifetime | Where | Protects | Quantum |
|---|---|---|---|---|---|
| `EK_A` | X25519 | One X3DH run | Initiator memory | DH2 to DH4 | **HNDL**. Public half sent in clear in `PreKeyEnvelope` |
| `SK` / `RK` | 32-byte HKDF output | Session | Memory, `ZeroizeOnDrop` | Root of every later key | Holds as a symmetric value, but derived only from X25519 outputs, so **inherits HNDL** |
| Ratchet keypair | X25519 | One DH ratchet step | Memory | Forward secrecy (G-3), post-compromise security (G-4) | **HNDL**. `ratchet_pub` travels in the unencrypted header of every message (§6.3) |
| `CK` | HMAC-SHA-256 chain | One chain | Memory | Message keys | Holds, but inherits HNDL from `RK` |
| `MK`, AEAD key and nonce | HKDF expansion | One message | Memory, zeroised after use | Message confidentiality and integrity | Holds, but inherits HNDL from `RK` |
| Skipped `MK`s | As above | Up to 7 days, cap 2,000 (T-6) | Memory | Out-of-order delivery | Holds, but inherits HNDL |
| `cek` | 32 random bytes, XChaCha20-Poly1305 | Life of one blob | Inside the ratcheted `Content` (§7.1) | Attachments, one-view media | Holds, but **inherits HNDL** because it travels inside the ratchet |
| SFrame base key | Derived from ratchet (T-15) | One call | Memory | Call media | Phase 5, will inherit HNDL |

### 3.3 Relay-side secrets and identifiers

| Item | Construction | Lifetime | Spec | Code | Quantum |
|---|---|---|---|---|---|
| Auth challenge nonce | 32 bytes `OsRng` | 60 s, consumed on lookup | §10.1 | `server/auth.rs:46` | n/a |
| Auth response | Ed25519 over `"ephemera_auth_v1" \|\| nonce` | Single use | §10.1, context string missing (F-4) | `server/auth.rs:75` | **Live**. Grants relay access only, never content (§10.2) |
| Session token | 32 random bytes, SHA-256 at rest, 15-minute TTL | 15 min | §10.2 | Not yet (`0002_auth_tokens.sql` is next) | Holds |
| Blob ID | 256-bit random | Life of blob | §7.1, T-9 | Not yet | n/a |
| `ct_digest` | SHA-256 of blob ciphertext | Life of blob | §7.1 | Not yet (no client) | Holds |
| Safety number | 5,200 iterations of SHA-512 | Permanent per identity pair | §9 | Not yet (no client) | Holds |

### 3.4 Domain-separation strings

| String | Primitive | Spec | Code |
|---|---|---|---|
| `ephemera_ikdh_v1` | Ed25519 | §3.1 | `core/keys.rs:14`, bare literal at `server/routes/accounts.rs:69` |
| `ephemera_spk_v1` | Ed25519 | §3.2 | `core/keys.rs:16` |
| `ephemera_x3dh_v1` | HKDF info | §4 | `core/kdf.rs:20` |
| `ephemera_ratchet_root_v1` | HKDF info | §5.2 | `core/kdf.rs:16` |
| `ephemera_msg_v1` | HKDF info | §5.4 | `core/kdf.rs:18` |
| `ephemera_fp_v1` | SHA-512 | §9 | Not yet |
| `ephemera_auth_v1` | Ed25519 | **Not in PROTOCOL.md** | `server/auth.rs:22`, duplicated in `examples/sign.rs:12` |
| `0x01` / `0x02` | HMAC chain inputs | §5.3 | `core/kdf.rs:66,70` |
| `0xFF` × 32 | X3DH prefix | §4 | `core/x3dh.rs:23` |

Every string carries a `_v1` suffix and the envelope carries a version byte with reserved bits (§6.1). That is the crypto agility the system already has: a new suite gets new strings, so old and new derivations can never collide, and a new envelope type or version can carry the new fields.

---

## 4. Findings

Ordered by severity. Fixes are described, not written.

| ID | Severity | Finding | Where | Fix direction |
|---|---|---|---|---|
| F-1 | **Medium**, breaks a MUST | §4 says "All DH outputs and `SK` MUST be zeroised immediately after `SK` is derived (T-8)". Only `dh_concat` is zeroised. The `dh1`..`dh4` arrays and the `out` copy in `agree()` are left on the stack. Worse, `dh_concat` starts as `Vec::new()` and grows 32 → 64 → 128 → 256 bytes as DH outputs are appended. Each reallocation frees the old buffer without wiping it, so `F`, `F‖DH1` and `F‖DH1‖DH2‖DH3` stay in freed heap memory. Same in `respond()`. | `core/x3dh.rs:89-103`, `128-141`, `147-152` | Allocate the full buffer once (160 bytes is the maximum) inside a zeroising wrapper, and wipe each per-DH copy after it is appended. Add a note to §4 that buffers holding DH output MUST NOT reallocate. |
| F-2 | Low | Ed25519 verification uses the non-strict `Verifier::verify`. `ed25519-dalek` documents that a weak (small-order) public key "can be used to generate a signature that's valid for almost every message", and that `verify_strict` rejects such keys. Every key verified here arrives from the untrusted relay (T-1, T-4). | `core/keys.rs:81,90`, `server/auth.rs:107`, `server/routes/accounts.rs:78` | Switch to `verify_strict`, and reject `is_weak()` keys at registration. State the strict rule in §1. |
| F-3 | Low | Ratchet DH outputs are not checked for the all-zero result. `SessionState::initiator` and `decrypt_inner` call `diffie_hellman` directly, not `agree()`. No current exploit, since the AEAD still fails without `RK` and decryption commits only on success (T-22), but the check is inconsistent. | `core/ratchet.rs:93,273,277` | Route through the same checked helper. Say in §5 whether the §4 check applies to ratchet steps. |
| F-4 | Low | `ephemera_auth_v1` is the only context string not in PROTOCOL.md (already in `NEXT.md`). `ephemera_ikdh_v1` is a bare literal on the server, so the two copies can drift silently. | `server/auth.rs:22`, `server/routes/accounts.rs:69` | Add the string to §10.1. Give the server one constant. |
| F-5 | Low | T-20 claims `cargo-audit` and `cargo-deny` as blocking CI checks. No CI exists (already in `NEXT.md`). Every primitive in §2 is a supply-chain dependency. | `THREAT-MODEL.md` T-20 | CI before any new crypto dependency lands, including the one ADR-001 adds. |
| F-6 | Info | TA-3 lists AES-GCM, but nothing in PROTOCOL.md uses it. Probably anticipates SFrame, whose cipher suites are AES-based. | `THREAT-MODEL.md:58` | Say so in TA-3, or drop it until Phase 5. |
| F-7 | Info | `subtle` is declared but never imported. | `crates/ephemera-core/Cargo.toml` | Remove it, or use it where a secret comparison appears. |
| F-8 | Info | `examples/mint.rs` writes both identity private keys to disk as plaintext base64. `*.key` is gitignored, and this is dev tooling only, but it contradicts TA-2. | `server/examples/mint.rs:14-23` | Keep it out of anything that ships. Add a one-line warning to the example's header comment. |
| F-9 | Info | The relay's database TLS runs on rustls's `ring` provider, which does not offer `X25519MLKEM768`. Local link, low priority. | `Cargo.lock` | Revisit when Postgres leaves the host. The `aws-lc-rs` provider offers the hybrid group. |

---

## 5. Quantum exposure

### 5.1 What a recording adversary gets

Take ADV-1 at national scale, plus ADV-3 or ADV-7 for what the relay stores. They record everything now and wait for a CRQC. Under TA-5, assume TLS gives no protection.

1. **Public keys are all available.** `IK_dh_B`, `SPK_B` and `OPK_B` sit in the relay database and pass through bundle fetches. `IK_dh_A` and `EK_A` are in the clear in every `PreKeyEnvelope` (§6.2).
2. **Shor's algorithm recovers the private halves.** That gives DH1 to DH4, then `SK`.
3. **Every ratchet step falls too.** `ratchet_pub` is in the unencrypted header of every message (§6.3), so every DH ratchet output, root key, chain key and message key can be recomputed.
4. **Attachments follow.** `cek` travels inside ratcheted content, so any captured blob ciphertext decrypts, one-view media included.
5. **Calls follow in Phase 5**, because SFrame keys derive from the ratchet.

So **G-1 fails retroactively for all recorded traffic, and G-3 gives no protection.** Forward secrecy assumes ephemeral private keys are gone for good. A CRQC recomputes them from public keys that were recorded.

### 5.2 What does not need to change now

- **Signatures (Ed25519).** Forging needs a CRQC at the moment of attack. Nothing recorded today becomes forgeable in a way that exposes past content. The relay auth signature grants relay access only (§10.2).
- **All symmetric and hash constructions.** XChaCha20-Poly1305, HKDF and HMAC with 256-bit keys, and SHA-256 and SHA-512 keep ample margin against Grover. NIST treats symmetric primitives at 128-bit classical security or above as outside the post-quantum transition.

### 5.3 Metadata

TLS between client and relay hides routing metadata from ADV-1: who fetches whose bundle, and the recipient of each envelope (A-5, A-6, NG-4). If the reverse proxy negotiates classical key exchange only, that metadata is HNDL-exposed too. The fix costs nothing: choose a proxy with `X25519MLKEM768` enabled.

---

## 6. ADR-001: Hybrid post-quantum key agreement

**Status:** Proposed
**Date:** 2026-12-04
**Decider:** Pradeep Lingam Rajalingam

### 6.1 Context

- §5.1 shows that every message, attachment and future call is HNDL-exposed. ADV-1 at national scale is exactly the actor HNDL describes.
- Nothing is deployed, so there are no users, sessions or stored bundles to migrate. The prekey endpoints (`keys::publish`, `keys::bundle`, `keys::count`) are still `todo!()`. Their tables have not been designed past `0001_init.sql`. This is the cheapest moment the project will ever have to make this change.
- Agility is already in place: versioned context strings, an envelope version byte and reserved bits (§3.4).
- External timelines: NIST deprecates quantum-vulnerable key establishment after 2030 and disallows it after 2035 (NIST IR 8547, October 2026). The NCSC wants high-priority migration done by 2031 and everything by 2035.
- Prior art: Signal added PQXDH to its initial key agreement in 2023. In October 2025 it added the Sparse Post-Quantum Ratchet (SPQR), combined with the Double Ratchet as the "Triple Ratchet".

### 6.2 Options considered

**Option A: no change, record as residual risk**

| Dimension | Assessment |
|---|---|
| Complexity | None |
| Cost | Nothing now. A full migration later, with live sessions and stored bundles |
| Security | G-1 and G-3 fail against HNDL, permanently, for everything sent before a later fix |
| Familiarity | n/a |

**Option B: hybrid initial key agreement, PQXDH-style**

Add an ML-KEM-768 encapsulation to X3DH and feed its shared secret into the same HKDF as the four DH outputs.

| Dimension | Assessment |
|---|---|
| Complexity | Medium. One new key type, one new KDF input, one new envelope field, one new table |
| Cost | ML-KEM-768 encapsulation key 1,184 B, ciphertext 1,088 B. Bundle +1,252 B (key, id, signature). First message +1,092 B. Uploading 100 one-time PQ prekeys is about 125 KB raw, roughly 165 KB as base64 JSON, inside the relay's 1 MiB body limit (`config.rs:23`). Later messages: no change |
| Security | Defeats HNDL for any session without a state compromise. Every later root key chains from `SK`, so breaking every ratchet DH still leaves the attacker without `RK_0`. Never weaker than X3DH, because an attacker has to break X25519 *and* ML-KEM |
| Familiarity | New primitive, but the protocol shape stays X3DH plus one input. A formally analysed design to follow |

**Option C: Option B plus a post-quantum ratchet, SPQR-style**

| Dimension | Assessment |
|---|---|
| Complexity | High. ML-KEM keys and ciphertexts chunked across many messages with erasure coding, a third chain mixed into every message key |
| Cost | Rework of the just-stabilised ratchet and conformance suite |
| Security | Restores G-3 and G-4 against a quantum adversary mid-session, not just at setup |
| Familiarity | Research-grade. Signal built it with external partners and formal-methods tooling |

**Option D: replace X25519 with ML-KEM entirely**

Rejected. It loses all security if ML-KEM falls, and KEMs cannot do the static-static agreement (DH1) that gives X3DH its implicit mutual authentication.

### 6.3 Trade-off analysis

The real choice is between A, B and C. A saves effort only by spending it later at a higher price, on a system that will by then have real traffic exposed. C buys the most security but at a cost out of proportion to a learning project, and it would destabilise the part of the code that is finished and tested. B closes the urgent gap (HNDL) at moderate cost and touches only parts not yet built: prekey storage, bundle format and the first message.

What B leaves open is narrow. A quantum-capable attacker who *also* steals session state once can follow the session onwards, because healing (G-4) runs over X25519 ratchet steps. That needs an endpoint compromise as well as a CRQC, which is a far smaller population than "anyone who recorded traffic".

### 6.4 Decision

**Adopt Option B before the Phase 2 prekey endpoints are written.** Record the gap Option C would close as residual risk R-6. Reject Option D. As housekeeping, terminate client TLS at a proxy that negotiates `X25519MLKEM768`.

### 6.5 Design constraints for the PROTOCOL.md v0.4 text

1. **New keys.** `PQSPK`: one signed ML-KEM-768 "last-resort" prekey, rotated with `SPK`. `PQOPK_n`: one-time ML-KEM-768 prekeys, **signed** (unlike curve OPKs). Both are signed under a new context string, for example `ephemera_pqpk_v1 || kind || id_be || ek`.
2. **Bundles always carry exactly one PQ prekey**: a one-time key if any remain, otherwise the last-resort key. The relay consumes one-time PQ prekeys with the same single-statement `DELETE … RETURNING` pattern as curve OPKs (T-3).
3. **Derivation.** `SK = HKDF-SHA-256(ikm = F ‖ DH1 ‖ DH2 ‖ DH3 [‖ DH4] ‖ SS, salt = 0³², info = "ephemera_pqxdh_v1")`. The new info string guarantees a classical and a hybrid derivation can never produce the same key.
4. **Wire.** `PreKeyEnvelope` gains `pq_id` (u32) and the ML-KEM ciphertext (1,088 B), through a new envelope type or version so v0.3 decoders reject it cleanly. Still far inside the 64 KiB limit (§6.4).
5. **Responder.** Reject a consumed `PQOPK` id. Delete the `PQOPK` decapsulation key immediately after use. Zeroise `SS` with the DH outputs. F-1 applies here too.
6. **No classical fallback.** A v0.4 client MUST refuse a bundle without a valid, correctly signed PQ prekey. Otherwise a malicious relay (ADV-4) can strip the PQ prekey and silently downgrade the session to plain X3DH. With nothing deployed, there is no compatibility reason to allow fallback.
7. **Lessons from the PQXDH analysis** (Bhargavan, Jacomme, Kiefer and Schmidt):
   - *Key confusion.* Encodings of X25519 keys and ML-KEM keys must be impossible to confuse. A distinct signing context and an explicit `kind` byte cover this.
   - *KEM re-encapsulation.* If the KEM's shared secret does not bind the encapsulation key, compromising one PQ prekey can undermine sessions on others. ML-KEM has been shown to have the binding property PQXDH needs. Don't rely on that silently: either state the dependency in §1, or also feed a hash of the PQ prekey into the HKDF input.
8. **Library.** `libcrux-ml-kem` is formally verified with hax and F\*. Use the verified portable implementation, pin it in `Cargo.lock`, and record the choice and its rationale in §1 alongside the existing crates. That keeps the "no bespoke primitive" rule in §1.1. RustCrypto's `ml-kem` is the alternative from the same ecosystem as the current crates.
9. **Parameter set.** ML-KEM-768 is NIST's general-purpose level (Category 3) and matches the TLS hybrid group. Signal's PQXDH uses the 1024 parameter set. Moving to 1024 would add 384 B per key and 480 B per ciphertext, if the extra margin is wanted.

### 6.6 New conformance tests (§11)

13. **ML-KEM-768 known-answer vectors** from FIPS 203 / ACVP.
14. **PQXDH agreement:** both parties derive identical `SK`, with and without a curve OPK, and with one-time and last-resort PQ prekeys.
15. **Downgrade:** a bundle with no PQ prekey, or a PQ prekey with a bad signature, MUST abort session establishment.
16. **Ciphertext tamper:** flipping any bit of the ML-KEM ciphertext MUST cause the first AEAD to fail.
17. **PQ prekey replay:** a consumed `PQOPK` id MUST be rejected.

### 6.7 THREAT-MODEL.md v0.4 changes

Two review triggers in §11 fire: a new primitive enters TA-3, and a key is derived in a way §8 does not describe.

- **TA-3:** add ML-KEM-768 (FIPS 203).
- **ADV-8, Harvest-now-decrypt-later collector:** ADV-1 or ADV-3 data retained until a CRQC exists.
- **T-23:** HNDL against session establishment. Mitigation: hybrid key agreement (§6.5).
- **T-24:** PQ downgrade by stripping the PQ prekey from a bundle. Mitigation: no fallback (§6.5 item 6).
- **T-25:** KEM key confusion and re-encapsulation. Mitigation: §6.5 item 7.
- **R-6:** no post-quantum post-compromise security. One state compromise lets a quantum-capable recorder follow a session past DH-ratchet healing. Retire with a post-quantum ratchet.

### 6.8 Consequences

**Easier.** A defensible answer to "what happens when quantum computers arrive". Alignment with the NIST and NCSC timelines. HNDL closed for every session from v0.4 onwards.

**Harder.** Larger bundles and prekey tables. A second prekey type to rotate and replenish. Five more conformance tests. One more dependency to audit, which makes F-5 a prerequisite.

**To revisit.**

- *A post-quantum ratchet (Option C):* when R-6 matters more, for example if multi-device (R-2) or long-lived sessions arrive, or a reusable SPQR implementation appears.
- *Post-quantum identity signatures (ML-DSA):* as NIST's 2030 deprecation date approaches. `IK_sig` is permanent with no rotation path (NG-6), and any key change trips `IdentityChanged` (§5.7). Migrating identities needs a cross-signed rotation flow, which is a design problem in its own right. Record it as R-7.

### 6.9 Action items, in spec-first order

1. [ ] Fix F-1. It breaks an existing MUST and the new code path will copy the pattern.
2. [ ] Stand up CI with `cargo-audit` and `cargo-deny` (F-5) before adding a crypto crate.
3. [ ] Write PROTOCOL.md v0.4: §1 suite table, §2 key hierarchy, §3.2 bundle, §4 derivation, §6.2 envelope, §10 routes, §11 tests 13 to 17.
4. [ ] Write THREAT-MODEL.md v0.4: TA-3, ADV-8, T-23 to T-25, R-6, R-7, and a §12 entry.
5. [ ] Add `libcrux-ml-kem`. Make the known-answer test (13) pass first.
6. [ ] Implement the PQ prekeys in `keys.rs` and the hybrid derivation in `x3dh.rs`, with the new envelope fields in `ephemera-wire`.
7. [ ] Design PQ prekey storage into the Phase 2 migrations, *before* writing `keys::publish` and `keys::bundle`.
8. [ ] Choose a reverse proxy that negotiates `X25519MLKEM768`, and note it in the deployment guide.
9. [ ] Tidy F-2, F-3, F-4, F-6, F-7 and F-8.

---

## 7. References

- Signal, *The PQXDH Key Agreement Protocol*. https://signal.org/docs/specifications/pqxdh/
- Signal, *Signal Protocol and Post-Quantum Ratchets* (2 October 2025). https://signal.org/blog/spqr/
- Bhargavan, Jacomme, Kiefer, Schmidt, *Formal verification of the PQXDH post-quantum key agreement protocol*, USENIX Security 2024. https://www.usenix.org/conference/usenixsecurity24/presentation/bhargavan
- Cryspen, *An Analysis of Signal's PQXDH*. https://cryspen.com/post/pqxdh/
- NIST, FIPS 203 *Module-Lattice-Based Key-Encapsulation Mechanism Standard* (August 2024).
- NIST IR 8547, *Transition to Post-Quantum Cryptography Standards* (October 2026). https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf
- NCSC, *Timelines for migration to post-quantum cryptography*. https://www.ncsc.gov.uk/guidance/pqc-migration-timelines
- `libcrux-ml-kem` documentation. https://docs.rs/libcrux-ml-kem
- `ed25519-dalek` 2.2.0 source, `VerifyingKey::is_weak` and `verify_strict`.
