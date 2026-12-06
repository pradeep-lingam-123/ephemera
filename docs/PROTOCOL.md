# Protocol specification

**Project:** `ephemera`
**Version:** 0.8
**Status:** Normative for `ephemera-core`, `ephemera-wire`, the relay and the web client. v0.4 made session establishment hybrid post-quantum (PQXDH, §4); see `CRYPTO-INVENTORY.md` ADR-001. v0.5 specifies calls (§13) and client state at rest (§14), and closes O-3. v0.6 specifies the transport in front of the relay (§14.3). v0.7 pads every message and attachment (§7.3, closing O-4). v0.8 binds the initiator's agreement key to its identity in every first message (§4.2, §6.2; THREAT-MODEL.md T-27).
**Companion document:** `THREAT-MODEL.md` — goal and threat IDs referenced here (`G-*`, `T-*`) are defined there.

Requirement keywords (MUST, SHOULD, MAY) follow RFC 2119.

**Pairwise constraint.** Every session is between exactly two identities. Implementations MUST NOT introduce conversation identifiers, membership lists, sender-key distribution, or any abstraction anticipating more than two participants. A session is fully identified by the pair of identity keys in `AD_ident` (§4.1). This is a permanent property of the protocol, and code may rely on it.

---

## 1. Cryptographic suite

| Purpose | Algorithm | Crate |
|---|---|---|
| Signatures | Ed25519 | `ed25519-dalek` |
| Key agreement | X25519 | `x25519-dalek` |
| KDF | HKDF-SHA-256 | `hkdf` |
| Chain KDF | HMAC-SHA-256 | `hmac` + `sha2` |
| AEAD | XChaCha20-Poly1305 | `chacha20poly1305` |
| Hash | SHA-256 / SHA-512 | `sha2` |
| KEM | ML-KEM-768 (FIPS 203) | `libcrux-ml-kem` |

`libcrux-ml-kem` is formally verified with hax and F\*. Conformance test 13 cross-checks it byte for byte against RustCrypto's independent `ml-kem`. PQXDH relies on ML-KEM binding the encapsulation key into the shared secret, which removes the KEM re-encapsulation attack found in the PQXDH analysis; that property has been shown for ML-KEM, and this specification depends on it explicitly. Replacing the KEM requires re-establishing it.

### 1.1 Rationale for split identity keys

Each identity consists of **two** keys: an Ed25519 signing key `IK_sig` and an X25519 agreement key `IK_dh`. Signal uses a single Curve25519 key for both via XEdDSA. This specification deliberately does not, because XEdDSA is not available in an audited Rust crate and implementing it would violate the rule against writing our own primitives.

`IK_sig` is the canonical identity. `IK_dh` is bound to it by a self-signature included in the registration bundle (§3.1). A verifier that trusts `IK_sig` MUST verify that signature before using `IK_dh` for any agreement.

Cost: 32 additional bytes per identity, and the binding signature is a step that MUST NOT be skipped. Benefit: no bespoke primitive anywhere in the system.

### 1.2 Signature verification

Every Ed25519 verification MUST be strict: small-order ("weak") public keys and non-canonical signatures are rejected (`verify_strict` in `ed25519-dalek`). A weak public key can yield a signature that verifies for almost any message. Every key a client verifies arrives from the untrusted relay, and the relay rejects weak keys at registration.

### 1.3 Encoding conventions

- All integers are **big-endian**.
- All public keys are 32 bytes; Ed25519 signatures are 64 bytes.
- `Encode(pk)` for use in associated data is the raw 32-byte key with no framing.
- Byte-string literals in KDF `info` parameters are ASCII with no terminator.

---

## 2. Key hierarchy

```
IK_sig (Ed25519, long-term)
  └─ signs ─> IK_dh   (X25519, long-term)
  └─ signs ─> SPK     (X25519, rotated ~weekly, retained one generation)
  └─ signs ─> PQSPK   (ML-KEM-768, last-resort, rotated with SPK)
  └─ signs ─> PQOPK_n (ML-KEM-768, one-time, consumed on use)
              OPK_n   (X25519, one-time, unsigned, consumed on use)

PQXDH ──> SK ──> RK (root key)
                 └─ DH ratchet ──> RK', CK (chain key)
                                    └─ symmetric ratchet ──> MK (message key)
                                                              └─ HKDF ──> (aead_key, aead_nonce)
```

---

## 3. Registration and prekeys

### 3.1 Registration bundle

Published once at account creation.

```
RegistrationBundle
  ik_sig       : [u8; 32]   Ed25519 public
  ik_dh        : [u8; 32]   X25519 public
  ik_dh_sig    : [u8; 64]   Ed25519(IK_sig, "ephemera_ikdh_v1" || ik_dh)
  username     : UTF-8, 3..=32 bytes, NFC-normalised, [a-z0-9_.-]
```

The usernames `count` and `prekeys` are reserved, because they collide with the static routes `/v1/keys/count` and `/v1/keys/prekeys` (§10). The server MUST reject them at registration.

The server MUST verify `ik_dh_sig` at registration and reject on failure. This is a courtesy check only; clients MUST NOT rely on it (T-1 — the server is untrusted).

### 3.2 Prekey bundle

```
PreKeyBundle
  spk_id       : u32
  spk_pub      : [u8; 32]
  spk_sig      : [u8; 64]   Ed25519(IK_sig, "ephemera_spk_v1" || spk_id_be || spk_pub)
  opk_id       : u32        0xFFFFFFFF signals "none available"
  opk_pub      : [u8; 32]   all-zero when opk_id == 0xFFFFFFFF
  pq_id        : u32
  pq_kind      : u8         0x01 last-resort | 0x02 one-time
  pq_pub       : [u8; 1184] ML-KEM-768 encapsulation key
  pq_sig       : [u8; 64]   Ed25519(IK_sig, "ephemera_pqpk_v1" || pq_kind || pq_id_be || pq_pub)
```

In the JSON API (§10) the absence of a one-time prekey is `opk_id = 4294967295` with `opk_pub` set to `null`. Clients MUST treat a `null` `opk_pub` and the sentinel `opk_id` as the same condition, and MUST reject a bundle where only one of the two indicates absence.

Client behaviour:

- Clients MUST verify `spk_sig` against the pinned `ik_sig` before any DH (T-4). Failure aborts session establishment with no fallback.
- Clients MUST maintain at least 100 unconsumed OPKs and MUST replenish when the count drops below 25.
- The server MUST delete an OPK on issue and MUST NOT issue the same `opk_id` twice.
- When `opk_id == 0xFFFFFFFF`, the initiator MAY proceed with the three-DH variant but MUST surface this to the user interface layer as reduced initial forward secrecy. It MUST NOT be silent (T-2).
- SPK rotation retains the previous generation for 7 days to accommodate in-flight bundles.

### 3.3 Post-quantum prekeys

Every bundle carries exactly one ML-KEM-768 prekey, signed by `IK_sig`. There is no bundle without one and no classical fallback (T-24).

- Clients MUST maintain at least 100 unconsumed one-time PQ prekeys and MUST replenish below 25, alongside the classical OPKs.
- Clients MUST publish one last-resort PQ prekey and rotate it with the SPK. The server returns a one-time PQ prekey when any remain and the last-resort key otherwise.
- The server MUST delete a one-time PQ prekey on issue, atomically, exactly as for OPKs (T-3). The last-resort key is never deleted on issue.
- `pq_id` values are unique across both kinds for a given account, so a responder can find the decapsulation key from `pq_id` alone.
- The signature covers `pq_kind` and `pq_id`, so a one-time key cannot be presented as last-resort or under another id (T-25). Verifiers MUST also run the FIPS 203 encapsulation-key check before encapsulating.

---

## 4. PQXDH

Alice initiates to Bob. Alice has fetched and verified Bob's bundle, including the ML-KEM prekey signature. A bundle without a validly signed ML-KEM prekey MUST abort session establishment.

Alice generates an ephemeral `EK_A` (X25519) and encapsulates to Bob's ML-KEM prekey:

```
DH1 = X25519(IK_dh_A,  SPK_B)
DH2 = X25519(EK_A,     IK_dh_B)
DH3 = X25519(EK_A,     SPK_B)
DH4 = X25519(EK_A,     OPK_B)      // omitted entirely if no OPK
(CT, SS) = ML-KEM-768.Encaps(PQPK_B)
```

```
F  = 0xFF repeated 32 times
SK = HKDF-SHA-256(
       ikm  = F || DH1 || DH2 || DH3 [|| DH4] || SS,
       salt = [0u8; 32],
       info = "ephemera_pqxdh_v1",
       len  = 32
     )
```

An attacker must break X25519 *and* ML-KEM-768 to recover `SK`. A recording of today's traffic therefore stays sealed against a future quantum computer (T-23), and if ML-KEM were broken the protocol would be exactly as strong as classical X3DH. Because every later root key chains from `SK` (§5), breaking every ratchet DH step with a quantum computer still leaves the attacker without `RK_0`. What hybrid establishment does not provide is post-quantum post-compromise security; see R-6.

The info string changed from v0.3's `ephemera_x3dh_v1`, so a classical and a hybrid derivation can never collide.

All DH outputs, `SS` and `SK` MUST be zeroised immediately after `SK` is derived (T-8). The buffer holding the concatenation MUST be allocated at its maximum size (192 bytes) before the first output is written: a growable buffer that reallocates frees its old storage without wiping it, leaving partial key material in freed memory. Implementations MUST check each X25519 output for the all-zero result and abort if found. The same check applies to every DH ratchet step (§5).

### 4.1 Associated data

```
AD_ident = Encode(IK_sig_A) || Encode(IK_sig_B)
```

`AD_ident` is fixed for the lifetime of the session and is a component of the AEAD associated data of every message (§6.3). Ordering is initiator first, and both parties MUST compute it identically regardless of message direction.

### 4.2 Bob's side

Bob derives the same `SK` using the private counterparts. He MUST, before anything else:

0. Verify `ik_dh_sig`: an Ed25519 signature by `IK_sig_A` over `"ephemera_ikdh_v1" || IK_dh_A`, the same binding a bundle carries (§3.2), with strict verification (§1.2). Reject the envelope if it fails. Only `IK_dh_A` enters the key agreement, but `IK_sig_A` is what Bob pins and what the safety number is computed from. Without this check, a relay can put Alice's real signing key next to an X25519 key it controls, complete PQXDH with Bob as Alice, and leave the safety number matching the genuine one (THREAT-MODEL.md T-27).

Then:

1. Reject if `opk_id` refers to an already-consumed OPK (T-3).
2. Reject if `pq_id` refers to an already-consumed one-time PQ prekey (T-3). Last-resort PQ prekeys are reusable.
3. Reject if `EK_A` has been seen before in any session (T-3). A bounded LRU of the last 10,000 ephemeral keys is sufficient.
4. Decapsulate `CT`. ML-KEM uses implicit rejection: a tampered `CT` yields an unrelated `SS`, so the first AEAD fails rather than decapsulation (test 16).
5. Delete the OPK private key and any one-time PQ decapsulation key immediately upon successful derivation.

`ephemera-core` provides `ReplayGuard` for checks 1 to 3; the caller persists it.

---

## 5. Double Ratchet

### 5.1 Initialisation

Alice, after X3DH, holds `SK` and Bob's `SPK_B` as his initial ratchet public key:

```
RK_0 = SK
generate ratchet keypair (rpriv_A, rpub_A)
(RK_1, CK_send) = KDF_RK(RK_0, X25519(rpriv_A, SPK_B))
CK_recv = None
```

Bob initialises with `RK_0 = SK`, his ratchet keypair set to the SPK pair, and both chains empty. He performs his first DH ratchet step on receipt of Alice's first message.

### 5.2 Root KDF

```
KDF_RK(rk, dh_out):
  okm = HKDF-SHA-256(ikm = dh_out, salt = rk,
                     info = "ephemera_ratchet_root_v1", len = 64)
  return (okm[0..32] as RK', okm[32..64] as CK)
```

### 5.3 Chain KDF

```
KDF_CK(ck):
  MK  = HMAC-SHA-256(key = ck, data = 0x01)
  CK' = HMAC-SHA-256(key = ck, data = 0x02)
  return (CK', MK)
```

### 5.4 Message key expansion

```
okm         = HKDF-SHA-256(ikm = MK, salt = [0u8; 32],
                           info = "ephemera_msg_v1", len = 56)
aead_key    = okm[0..32]
aead_nonce  = okm[32..56]
```

Because `MK` is unique per message, `aead_nonce` is unique per key and the 192-bit XChaCha20 nonce space is never at risk. `MK` MUST be zeroised after expansion.

### 5.5 Skipped keys

On receiving a message with `n` greater than expected, the receiver advances the chain and stores intermediate `MK`s keyed by `(ratchet_pub, n)`.

- `MAX_SKIP = 1000` per chain. Exceeding it aborts processing of that message and MUST NOT partially mutate session state (T-6).
- `MAX_STORED_SKIPPED = 2000` across the session, evicted oldest-first.
- Skipped keys expire after 7 days and are zeroised on eviction or expiry. Each key carries the wall-clock time it was stored, because the map is persisted (§14) and a monotonic clock does not survive a restart. A clock moved forward expires keys early, which costs a late message; a clock moved back delays expiry, bounded by `MAX_STORED_SKIPPED`. Skipped keys are not ephemeral content, so §8.2 does not apply to them.
- A skipped key MUST be deleted immediately on use — this is what makes replay detection (T-5) work.
- Decryption MUST NOT mutate session state unless the AEAD verifies. An implementation that advances the chain, stores skipped keys, or performs a DH ratchet step before authenticating the payload allows an attacker to desynchronise a session with forged ciphertext, without breaking any cryptography. Implementations SHOULD operate on a copy of the session and commit only on success.

### 5.6 Session state

```
SessionState
  ad_ident            : [u8; 64]
  peer_identity       : [u8; 32]   Ed25519, pinned
  phase               : SessionPhase
  rk                  : [u8; 32]
  ratchet_priv        : Option<X25519Secret>
  ratchet_pub         : [u8; 32]
  remote_ratchet_pub  : Option<[u8; 32]>
  ck_send, ck_recv    : Option<[u8; 32]>
  n_send, n_recv      : u32
  pn                  : u32
  skipped             : Map<([u8;32], u32), (MessageKey, Instant)>
```

Every secret-bearing field MUST be `ZeroizeOnDrop`.

### 5.7 State machine

```
Uninitialised
     │ send first message
     ▼
PendingInitial ──── receive any message ────► Established
     │                                             │
     │ receive first message                       │ peer ik_sig changes
     ▼                                             ▼
Established ◄──────────────────────────────── IdentityChanged
                                                   │ user re-verifies
                                                   ▼
                                              Established
```

`PendingInitial` means Alice has sent but not received; every outbound message in this state MUST be wrapped as a `PreKeyEnvelope` (§6.1), because Bob may not have processed any of them yet.

`IdentityChanged` is terminal until the user acts. Clients MUST block sending and MUST display a hard warning (T-1). Auto-accepting a changed identity key defeats the only defence against a malicious relay.

---

## 6. Wire format

### 6.1 Envelope framing

```
Offset  Size  Field
0       4     magic       = "EPHM"
4       1     version     = 0x03
5       1     type        0x01 PreKeyEnvelope | 0x02 RatchetMessage
6       2     reserved    = 0x0000, MUST be zero, receiver MUST reject otherwise
8       ...   body
```

### 6.2 Bodies

**PreKeyEnvelope (type 0x01)**

```
0    32   ik_sig_a
32   32   ik_dh_a
64   64   ik_dh_sig  Ed25519 by ik_sig_a over "ephemera_ikdh_v1" || ik_dh_a (§4.2)
128  32   ek_a
160  4    spk_id
164  4    opk_id
168  4    pq_id
172  1088 pq_ct      ML-KEM-768 ciphertext
1260 4    inner_len
1264 ...  inner      a complete RatchetMessage, magic and all
```

Version `0x01` envelopes, which had no `pq_id` or `pq_ct`, and version `0x02` envelopes, which had no `ik_dh_sig`, MUST be rejected.

**RatchetMessage (type 0x02)**

```
0    32   ratchet_pub
32   4    pn        previous sending chain length
36   4    n         message number in current chain
40   4    ct_len
44   ...   ciphertext
```

### 6.3 Associated data

```
AD = envelope_header(8 bytes) || body_header || AD_ident
```

where `body_header` is every byte of the body preceding `ciphertext`. This binds the ratchet public key, `pn`, `n`, and both identities into the AEAD tag, so headers cannot be swapped between messages or replayed into another session (T-7).

Headers are **not** encrypted in v1. An observer sees ratchet public keys and message counters, which permits conversation linkage at the relay. Header encryption is deferred; tracked as residual risk in the threat model alongside R-3.

### 6.4 Size limits

Envelopes exceeding 64 KiB MUST be rejected. A padded `Content` is at most 32,768 bytes (§7.3), so even a `PreKeyEnvelope` carrying the largest one stays well inside the limit. Anything larger goes to the blob store as an attachment (§7.1).

---

## 7. Content payload

The AEAD plaintext is a `Content` structure. This layer is invisible to the server.

```
0    1    content_type
1    1    flags
2    8    sent_at_ms      sender-claimed, UTC milliseconds — advisory only
10   4    ttl_ms          0 = no expiry
14   4    body_len
18   ...  body
...  ...  padding         zero bytes up to the bucket size (§7.3)
```

| `content_type` | Meaning |
|---|---|
| 0x01 | Text (UTF-8) |
| 0x02 | Attachment descriptor |
| 0x03 | Call signalling (§13.1) |
| 0x04 | Receipt |
| 0x05 | Session control |

| `flags` bit | Meaning |
|---|---|
| 0 | One-view content |
| 1 | Expires after `ttl_ms` |
| 2–7 | Reserved, MUST be zero |

### 7.1 Attachment descriptor (0x02)

```
0    32   blob_id       random, 256-bit
32   32   cek           content encryption key, unique per blob (T-13)
64   24   cek_nonce
88   32   ct_digest     SHA-256 of the stored ciphertext
120  8    plaintext_len
128  2    mime_len
130  ...  mime          IANA type, ASCII
```

Encryption is XChaCha20-Poly1305 with `cek` over the plaintext followed by zero bytes up to its padded length (§7.3). `plaintext_len` is the length before padding. The client MUST verify `ct_digest` before attempting decryption, so a malicious blob store cannot feed arbitrary bytes into the AEAD.

`cek` exists only inside this descriptor, which is itself inside the ratcheted envelope. It is never transmitted separately and never reaches the server.

### 7.2 Receipt (0x04)

```
0    16   ref_id        message identifier being acknowledged
16   1    kind          0x01 delivered | 0x02 viewed | 0x03 expired
```

`ref_id` is the acknowledged envelope's `message_id`: the first 16 bytes of SHA-256 over the complete encoded envelope (§6.1) as sent. Both sides compute it from the same bytes, so it is never transmitted alongside the message and tells the relay nothing it does not already hold.

| Content | Receipt sent by the recipient |
|---|---|
| Ordinary (`flags` = 0) | `delivered` on successful decryption |
| One-view | `viewed` when the viewer is closed |
| Expiring | `expired` when the timer fires |

A `viewed` receipt for one-view content triggers local deletion of the sender's copy. Receipts are padded like any other `Content` (§7.3), so on the wire they look like short texts. Receipts are themselves `Content` with `flags` = 0 and are never acknowledged, so they cannot loop. They are best effort: a lost receipt costs a status label, never a security property.

### 7.3 Padding

Without padding, the relay and anyone watching it can tell a two-letter reply from a paragraph, a receipt from a text, and call signalling from both (NG-3, R-5). Every length that leaves the device is therefore rounded up to a bucket.

**Messages.** An encoded `Content` (header, body) is followed by zero bytes up to the smallest power of two that holds it, with a minimum of 256 bytes:

```
padded_len = max(256, next_power_of_two(18 + body_len))      256 ≤ padded_len ≤ 32768
```

There are eight buckets, 256 to 32,768 bytes. A `Content` that would need more than 32,768 bytes (a body over 32,750 bytes) MUST NOT be sent as a message; send it as an attachment. Since the ratchet header and AEAD tag have fixed sizes, every envelope of one type in one bucket has the same length. In practice almost all traffic, short texts, receipts, attachment descriptors and ICE candidates alike, falls in the 256-byte bucket.

**Attachments.** Blob plaintext is padded with zero bytes to

```
padded_len = padme(max(256, plaintext_len))
padme(L):  E = floor(log2 L);  S = floor(log2 E) + 1;  m = 2^(E − S) − 1
           return (L + m) AND NOT m
```

Padmé (Nikitin et al., *Reducing Metadata Leakage from Encrypted Files and Communication with PURBs*, PETS 2019) adds at most about 12% and leaves O(log log L) bits of the length observable. Doubling, as for messages, would cost up to 100% on large files.

**Receivers** MUST reject a `Content` whose total length is not exactly the `padded_len` its `body_len` implies, and MUST reject any non-zero padding byte, in messages and attachments alike. Padding is inside the AEAD, so this is not an integrity check: it keeps encodings canonical, so a non-conforming sender fails loudly instead of standing out on the wire.

---

## 8. Ephemeral content

### 8.1 Server-enforced single retrieval

The blob record carries `state ∈ {unread, consumed}`. Retrieval is a single atomic statement (T-10):

```sql
UPDATE blobs
   SET state = 'consumed', consumed_at = now()
 WHERE blob_id = $1
   AND recipient_id = $2
   AND state = 'unread'
RETURNING storage_key;
```

Zero rows returned means already consumed, and the handler returns 410 Gone. A read-then-delete sequence is **non-conformant** — two concurrent requests would both succeed.

The object is deleted from storage asynchronously within 60 seconds of the state transition. The state flag, not the object lifetime, is the enforcement point.

### 8.2 Timers

Expiry timers cannot depend on a server-supplied timestamp: the server cannot insert one into a payload it cannot read, and anything it attaches outside the envelope is unauthenticated and attacker-controllable under ADV-4. Nor can they depend on the device's wall clock, which the user controls.

- The expiry timer starts at **local view time**, measured on a monotonic clock (`Instant` / `performance.now()`).
- `sent_at_ms` in the `Content` header is advisory display metadata only and MUST NOT drive expiry.
- If the monotonic reference is lost — process restart, tab discard, device reboot — unexpired ephemeral content MUST be treated as expired and deleted. Failing closed is correct here: the cost is a lost message, and the alternative is an unbounded window.


### 8.3 Client obligations for one-view content

- Decrypt into memory only; never write plaintext to disk, IndexedDB, or a platform media cache (T-12).
- Render from an object URL, revoke it on dismissal, zeroise the buffer.
- Delete the message key and any skipped-key entry immediately after render.
- On Android, set `FLAG_SECURE` for the duration of display.
- The UI states "deleted after viewing". It MUST NOT state or imply that the recipient cannot retain the content (NG-1).

---

## 9. Safety numbers

Displayed for out-of-band identity verification (TA-4), 60 decimal digits total.

```
fingerprint(ik_sig, username):
    h = "ephemera_fp_v1" || 0x00 || ik_sig || username
    repeat 5200 times: h = SHA-512(h || ik_sig)
    take h[0..30], split into six 5-byte groups
    each group -> be_u40 mod 100000, zero-padded to 5 digits
```

The displayed number is the concatenation of both parties' fingerprints, ordered by lexicographic comparison of the two `ik_sig` values so both sides render identically.

The iteration count is a deliberate cost to make bulk fingerprint-collision search expensive. It MUST NOT be reduced.

---

## 10. Server API surface

The relay stores and forwards. It performs no cryptographic operation on user content.

| Method | Path | Purpose |
|---|---|---|
| `POST` | `/v1/accounts` | Register; publishes `RegistrationBundle` |
| `POST` | `/v1/auth/challenge` | Issue a 60-second nonce (§10.1) |
| `POST` | `/v1/auth/verify` | Exchange a signed nonce for a session token (§10.2) |
| `POST` | `/v1/keys/prekeys` | Upload any of: SPK, OPKs, last-resort PQ prekey, one-time PQ prekeys |
| `GET` | `/v1/keys/{username}` | Fetch a `PreKeyBundle`; consumes one OPK and one one-time PQ prekey where available |
| `GET` | `/v1/keys/count` | Remaining one-time prekeys of each kind, drives replenishment |
| `WS` | `/v1/ws` | Bidirectional envelope stream |
| `POST` | `/v1/blobs` | Upload attachment ciphertext, returns `blob_id` |
| `GET` | `/v1/blobs/{blob_id}` | Retrieve; atomic consume for one-view (§8.1) |
| `GET` | `/v1/turn` | Short-lived TURN credentials for one call (§13.5) |
| `GET` | `/*` | The web client, when the relay is started with `WEB_DIR` (§14.2) |

Every route except registration, the two authentication routes and the health checks requires a session token. Bundle fetches are rate-limited per caller (T-2). The relay verifies every prekey signature on upload against the caller's `IK_sig` and stores nothing from a request that contains a bad one; like the registration check, this keeps unusable rows out of the database and is not a guarantee clients may rely on (T-1).

### 10.1 Authentication

Authentication is a signature over a server-issued challenge using `IK_sig`:

```
auth_sig = Ed25519(IK_sig, "ephemera_auth_v1" || nonce)
```

`nonce` is 32 random bytes. The context string is distinct from every other in this specification, so a signature harvested here can never be replayed as an identity binding or a prekey signature.
The nonce is valid for 60 seconds and is consumed on lookup, not on success:
a nonce that has been presented once is gone whether or not the signature
verified. The server issues a challenge for any well-formed username, whether
or not an account exists, and fails only at verification (T-21).

`IK_sig` is the only durable credential in the system. It never leaves the
device, is not derived from anything the user can remember, and has no
recovery path. There is no password, no reset flow, no escrow, and no
server-side material from which a user's identity can be reconstituted (NG-6).

### 10.2 Session tokens

A successful verification returns an opaque session token, presented on
subsequent requests as `Authorization: Bearer <token>`.
The token is a short-lived session artifact, not a credential in the sense of
§10.1. It is bounded in three ways, and all three are load-bearing:

- **It authenticates to the relay only.** The relay holds no key that decrypts
  anything. A stolen token grants an attacker the relay's API surface —
  fetching prekey bundles, sending and receiving envelopes as that account —
  and no access whatsoever to message content, past or future.
- **It expires.** Possession confers nothing after the lifetime elapses; there
  is no refresh and no long-lived form.
- **It cannot be escalated.** A token does not authorise identity-key change,
  and cannot be exchanged for `IK_sig` or for any longer-lived credential.

Tokens are stored as SHA-256 hashes; the server retains no value that can be
replayed from a database dump (T-19). Expired rows are deleted on lookup and
swept periodically.

This is what "no recoverable credential" means in this specification: nothing
the server holds, and nothing the operator can be compelled to produce, allows
impersonation beyond the token lifetime or decryption at any point (ADV-7).

Browsers cannot set headers on a WebSocket, so `/v1/ws` also accepts the token as a subprotocol: the client offers `["ephemera.v1", "bearer.<token>"]` and the server selects `ephemera.v1`. Tokens never appear in a URL, where they would reach access logs (T-19).

A WebSocket MUST NOT outlive the token that opened it. The relay closes the connection with code `4001` when the token expires; the client signs a new challenge and reconnects. Checking only at connect time would make the effective bound the connection's lifetime, not 15 minutes.

### 10.3 Envelope stream

`/v1/ws` carries JSON text frames.

| Direction | Frame | Meaning |
|---|---|---|
| client → relay | `{"type":"send","ref":R,"to":USERNAME,"body":B64}` | Queue an envelope. `ref` is the client's reference, at most 64 bytes |
| relay → client | `{"type":"sent","ref":R}` | Queued |
| relay → client | `{"type":"error","ref":R,"code":C}` | Refused: `bad_envelope`, `unknown_recipient`, `bad_recipient`, `mailbox_full`, `rate_limited`, `bad_frame`, `internal` |
| relay → client | `{"type":"envelope","id":UUID,"from":USERNAME,"body":B64}` | A queued envelope |
| client → relay | `{"type":"ack","id":UUID}` | Received; the relay deletes it |

The relay validates only what routing needs: base64, the 64 KiB ceiling (§6.4) and the envelope structure. Delivery is at-least-once: an envelope is redelivered on reconnect until acknowledged, and duplicates are harmless because the ratchet rejects replays (T-5). On acknowledgement the row is deleted. Undelivered envelopes are deleted after 30 days. Each account may hold 10,000 queued envelopes and send 600 per minute.

`from` is the relay's claim. It tells the recipient which session to try, and nothing more: `AD_ident` binds both identities into every AEAD tag (§6.3), so a relay that lies about `from` produces a message that fails to decrypt, not one attributed to the wrong person.

### 10.4 Blobs

`POST /v1/blobs` takes the attachment ciphertext as the raw body, with the recipient in `X-Ephemera-Recipient` and one-view status in `X-Ephemera-One-View: 1|0`. Headers rather than the query string keep the recipient out of access logs. The relay returns a random 256-bit `blob_id` (T-9). Bodies are limited to 25 MiB by default.

`GET /v1/blobs/{blob_id}` succeeds only for the recipient; anyone else gets 404. One-view blobs are consumed with the single atomic statement in §8.1 and answer 410 thereafter. Consumed objects are deleted from storage at once and in any case by the next sweep, within 60 seconds. Unfetched blobs expire after 30 days.

---

## 11. Conformance vectors

`ephemera-core` MUST ship deterministic tests covering:

1. **HKDF** — RFC 5869 vectors.
2. **X25519** — RFC 7748 §6.1 vectors.
   - 2c. **Ed25519** — RFC 8032 §7.1 vectors (TEST 1, 2, 3 and SHA(abc)): public key from secret, deterministic signature equal to the published one, strict verification.
   - 2d. **Ed25519 strictness** (§1.2) — a non-canonical `S` (S + L) MUST be rejected, the identity point MUST be flagged as weak, and the trivial signature (R = identity, S = 0) under it MUST fail strict verification. These are the edge cases where implementations differ, so they are pinned rather than assumed to survive an upgrade.
3. **X3DH** — fixed keypairs, four-DH and three-DH variants, asserting both parties derive identical `SK`.
4. **Ratchet, in order** — 100 messages each direction, alternating.
5. **Ratchet, out of order** — deliver 1..50 in reverse; all MUST decrypt.
6. **Ratchet, dropped** — drop messages 10–20; 21 onward MUST decrypt.
7. **Skip cap** — a jump of `MAX_SKIP + 1` MUST error and leave session state unchanged.
8. **Replay** — re-delivering a decrypted message MUST error.
9. **Header tamper** — flipping any bit in `pn`, `n`, or `ratchet_pub` MUST fail the AEAD.
10. **Cross-session** — a valid envelope from session A MUST fail against session B.
11. **Atomicity under forgery** — a message with a valid header, an advanced `n`, and a forged ciphertext MUST error and leave `rk`, `n_recv`, and the skipped-key map unchanged.
12. **Map ceiling** — the skipped-key map MUST NOT exceed `MAX_STORED_SKIPPED` across repeated large skips and ratchet steps.
13. **ML-KEM-768 known answers** — the KEM MUST agree byte for byte with an independent implementation on keys, ciphertexts and shared secrets for fixed seeds.
14. **PQXDH agreement** — with and without an OPK, and with one-time and last-resort PQ prekeys, both parties derive identical `SK`.
15. **No downgrade** — a PQ prekey with a bad signature, a relabelled kind, a changed id, or another identity's signature MUST abort establishment.
16. **Ciphertext tamper** — flipping any bit of `pq_ct` MUST cause the first AEAD to fail.
17. **Initial replay** — a repeated `EK_A`, a consumed OPK id, or a consumed one-time PQ id MUST be rejected; a last-resort PQ key MAY be reused.

18. **SFrame** — the key schedule, nonce and AEAD MUST reproduce the RFC 9605 Appendix C.3 vector for cipher suite 0x0004, in the core and in the browser worker alike.
19. **State round trip** — a session exported and re-imported mid-conversation MUST continue in both directions; truncated state or an unknown `STATE_VERSION` MUST be rejected.
20. **Safety numbers** — both parties MUST compute the same 60 digits, and substituting either identity key MUST change them.
21. **Padding** — a 2-byte and a 200-byte text MUST produce envelopes of identical length; a body that does not fit 32,768 bytes MUST be refused before the ratchet advances; non-zero padding or a non-canonical length MUST be rejected; Padmé MUST match the formula in §7.3 and stay within 12% overhead.
22. **Identity binding** — a `PreKeyEnvelope` whose `ik_dh_a` is not signed by `ik_sig_a` MUST be rejected before any key agreement, pin or prekey consumption, including when `ik_sig_a` is a genuine identity key (T-27).

Tests 4–6 SHOULD additionally be expressed as `proptest` properties over randomised delivery orderings.

---

## 12. Open items

| ID | Item |
|---|---|
| O-1 | Header encryption to reduce relay-side linkability |
| O-2 | Sealed sender; interacts with the auth model in §10 |
| O-3 | ~~SFrame key derivation for calls~~ — resolved in v0.5, §13.2 |
| O-4 | ~~Bucketed padding for envelope sizes~~ — resolved in v0.7, §7.3 |
| O-5 | Key transparency log (R-1) |
| O-6 | Post-quantum ratchet (SPQR-style) for post-quantum post-compromise security (R-6) |
| O-7 | Post-quantum identity signatures (ML-DSA) and a cross-signed identity rotation flow (R-7) |

---

## 13. Calls

Calls are 1:1 audio and video over WebRTC. Two independent layers protect media: DTLS-SRTP between the browsers, and SFrame (RFC 9605) above it, under keys that never touch DTLS or any server (T-15). Media always flows through TURN (T-14).

### 13.1 Signalling

Call signalling is `Content` with `content_type` 0x03 and `flags` 0, sent through the ordinary ratchet. The relay cannot tell a call message from any other. The body is a UTF-8 JSON object:

| `t` | Fields | Meaning |
|---|---|---|
| `offer` | `call`, `sdp`, `video`, `secret` | Start a call |
| `answer` | `call`, `sdp`, `secret` | Accept it |
| `ice` | `call`, `c` | One ICE candidate |
| `end` | `call`, `reason` | `ended`, `declined`, `busy`, `no_answer` or `failed` |

`call` is a random 16-byte id, hex-encoded, chosen by the caller. Messages whose `call` does not match the current call are ignored. A client already in a call answers a new `offer` with `end`/`busy`. Signals are sent strictly in order, so a candidate never overtakes its offer.

### 13.2 Call secrets and base keys

Each party generates a fresh 32-byte `call_secret` and sends it base64-encoded in `secret`, so only inside the ratchet. Each party's media is protected under a base key derived from its own secret:

```
base_key = HKDF-SHA-256(salt = call_id, ikm = call_secret,
                        info = "ephemera_sframe_v1", L = 16)
```

The secret inherits the session's authentication: only the holder of the peer's ratchet state can read it, and a relay that substitutes SDP cannot substitute the secret. It also inherits forward secrecy: secrets live in memory for the length of the call and are wiped when it ends. Deriving keys from the ratchet root instead (the v0.4 wording of O-3) was rejected: the two parties' root keys move at different moments, so they cannot both read the same root at call time without extra synchronisation (THREAT-MODEL.md §12).

### 13.3 SFrame parameters

Cipher suite `AES_128_GCM_SHA256_128` (0x0004). Key and salt come from RFC 9605 §4.4.2:

```
sframe_secret = HKDF-Extract("", base_key)
sframe_key    = HKDF-Expand(sframe_secret, "SFrame 1.0 Secret key "  || KID || 0x0004, 16)
sframe_salt   = HKDF-Expand(sframe_secret, "SFrame 1.0 Secret salt " || KID || 0x0004, 12)
nonce         = sframe_salt XOR be96(CTR)
```

`KID` is an 8-byte big-endian integer in the labels. Every (sender, track kind) pair has its own KID, so two encoders with independent counters never share a key:

| KID | Sender | Track |
|---|---|---|
| 0 | caller | audio |
| 1 | caller | video |
| 2 | callee | audio |
| 3 | callee | video |

`CTR` starts at 0 for each KID and increments per frame. A KID outside the peer's two values is rejected.

### 13.4 Frame layout

```
frame = clear || header || AES-GCM(sframe_key, nonce, aad = header || clear, payload)
```

`header` is the RFC 9605 §4.3 header for `(KID, CTR)`. For audio, `clear` is empty. For video the codec is restricted to VP8, and `clear` is the first 10 bytes of a key frame or the first 3 of a delta frame. The RTP depacketizer reads these bytes to find key frames, so they stay readable, but as SFrame metadata they are authenticated: changing one fails the tag.

A receiver drops, without passing to the decoder, any frame that is too short, carries an unknown KID, fails authentication, or repeats a `CTR` within a 1,024-frame window per KID. No frame is ever sent in clear: a sender with no key yet drops the frame.

### 13.5 Transport

Clients MUST create the peer connection with `iceTransportPolicy: "relay"` and MUST discard any received candidate whose type is not `relay` (T-14). Credentials come from `GET /v1/turn`: coturn's `use-auth-secret` scheme, username `<expiry>:<random id>`, password `base64(HMAC-SHA1(secret, username))`, valid for 10 minutes. The random id keeps account names out of TURN logs.

If the relay has no TURN server (`/v1/turn` answers 404), or the browser cannot run an encoded transform, there is no call. Clients MUST NOT fall back to direct connections or unencrypted frames.

---

## 14. Client state at rest

### 14.1 State encoding

Account and session state is a versioned binary encoding (`STATE_VERSION` = 1): the identity, current and previous signed prekeys, one-time and PQ prekeys with their publication marks, the replay guard, and each peer's pinned identity, verification flag and ratchet state. Decoding rejects truncated input and unknown versions. The encoding holds private keys in clear, so it MUST only ever be written encrypted (§14.2).

The client persists state after every ratchet step and before the resulting envelope leaves the device, so a crash can lose a message but never reuse a message key.

### 14.2 Web client

- State and message history are stored in IndexedDB, each record AES-256-GCM encrypted under a WebCrypto key created with `extractable: false` (TA-2). The record name is bound in as associated data, so records cannot be swapped.
- One-view and expiring content is never written to storage (§8.2, §8.3).
- All protocol logic runs in Rust compiled to WebAssembly. JavaScript moves bytes and draws the UI; it never builds an envelope or derives a key.
- Every response carries a Content Security Policy with no inline script or style: `default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; worker-src 'self'; style-src 'self'; img-src 'self' blob:; media-src 'self' blob:; connect-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'`, plus `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer` and a `Permissions-Policy` limiting camera and microphone to the page itself.

### 14.3 Transport

The relay speaks plain HTTP and MUST NOT listen on a public interface. A TLS terminator in front of it (`deploy/Caddyfile`) MUST:

- accept TLS 1.3 only. Hybrid groups exist only in 1.3, and 1.3 signs the handshake transcript, so an attacker cannot remove the hybrid key share from a client that offered it;
- prefer `X25519MLKEM768`, falling back to `X25519` for clients that do not offer it, so recorded handshakes of capable clients stay confidential against a future quantum computer (ADV-8);
- send `Strict-Transport-Security` for at least a year, and redirect plain HTTP;
- pass the relay's security headers (§14.2) through unchanged.

For the protocol, this layer is defence in depth. For the web client it is not: it is what authenticates the code the browser runs (THREAT-MODEL.md TA-5, T-26).
