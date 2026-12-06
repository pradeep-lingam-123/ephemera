# Threat model

**Project:** `ephemera` (working name)
**Document status:** Phases 1 to 5 implemented
**Version:** 0.10
**Last reviewed:** 2026-12-06

---

## 1. Purpose and scope

This document defines what `ephemera` protects, who it protects against, and — equally important — what it does not protect against. Every security control in the codebase should trace to a goal (`G*`) or a threat (`T*`) listed here. Controls that trace to neither are unjustified complexity and should be removed.

Scope is a two-party (1:1) messaging system supporting text, file attachments, recorded audio/video, real-time calls, and a single-view message mode.

**`ephemera` is pairwise by design.** Group messaging is not a deferred feature; it is outside the architecture. Every session is a Double Ratchet between exactly two identities, and the codebase is free to assume this everywhere — no conversation IDs, no membership state, no group key agreement abstraction, no MLS. A future requirement for groups is a different product, not a later phase of this one.

Deferred (not permanently excluded): multi-device accounts, federation, phone-number identity.

---

## 2. System overview

Four components:

| Component | Runs where | Trusted for confidentiality? |
|---|---|---|
| Client | User device (browser/PWA, later Android) | Yes |
| Relay server | Operator-controlled VPS | **No** |
| Blob store | Object storage (R2/MinIO) | **No** |
| TURN/SFU | Operator-controlled VPS | **No** |

The relay is a store-and-forward queue for opaque ciphertext. The blob store holds encrypted attachments it cannot interpret. TURN relays media packets to prevent peer IP disclosure; media payloads are encrypted above the DTLS-SRTP layer using SFrame, so the relay cannot read them.

---

## 3. Assets

| ID | Asset | Impact if lost |
|---|---|---|
| A-1 | Message plaintext (text and media) | Critical |
| A-2 | Real-time call media | Critical |
| A-3 | Long-term identity private keys | Critical — enables impersonation and future MITM |
| A-4 | Double Ratchet session state (chain keys, message keys) | High — decrypts a window of traffic |
| A-5 | Social graph (who communicates with whom) | High |
| A-6 | Communication metadata (timing, frequency, message sizes) | Medium |
| A-7 | Account existence and username enumeration | Low–Medium |
| A-8 | Service availability | Medium |

---

## 4. Trust assumptions

These are assumed true. If any is false, the corresponding guarantees do not hold, and that is stated rather than defended against.

- **TA-1** The client device is uncompromised and the user is in physical control of it while unlocked.
- **TA-2** The platform keystore (WebCrypto non-extractable keys; Android Keystore/StrongBox) protects keys at rest as documented by the platform.
- **TA-3** The underlying primitives are sound: X25519, Ed25519, HKDF-SHA-256, XChaCha20-Poly1305, ML-KEM-768, AES-GCM. AES-GCM is used only on the client: for local state encryption under a non-extractable WebCrypto key (TA-2) and for SFrame call media (T-15). For session establishment, soundness of *either* X25519 or ML-KEM-768 suffices (T-23).
- **TA-4** The user can perform an out-of-band verification (safety number comparison) when they need certainty about a peer's identity key.
- **TA-5** For the protocol, TLS to the relay is defence in depth: every guarantee in PROTOCOL.md holds with TLS stripped. TLS is load-bearing in two other places. It hides metadata from network observers (who connects, when, how much), and for the web client it is the only thing authenticating the code the browser runs, so stripping it breaks every guarantee there (T-26).

---

## 5. Adversaries

| ID | Adversary | Capability |
|---|---|---|
| ADV-1 | Passive network observer | Reads all traffic in transit; ISP, Wi-Fi operator, or national-scale collection |
| ADV-2 | Active network attacker | Additionally drops, delays, reorders, replays, and injects; attempts MITM |
| ADV-3 | Honest-but-curious operator | Full read access to relay DB, blob store, and logs; follows the protocol |
| ADV-4 | Malicious operator | Additionally serves forged prekey bundles, withholds or replays messages, substitutes identity keys |
| ADV-5 | Malicious recipient | A legitimate conversation participant who abuses their access |
| ADV-6 | Device thief | Physical possession of a locked device |
| ADV-7 | Legal compulsion of the operator | Compels disclosure of all server-side state |
| ADV-8 | Harvest-now-decrypt-later collector | ADV-1 or ADV-3 data retained until a cryptographically relevant quantum computer exists; then runs Shor's algorithm against every recorded public key |

ADV-4 is the design driver. If the system is secure against a fully malicious operator, it is secure against ADV-3 and ADV-7 by construction — the operator has nothing useful to disclose.

---

## 6. Security goals

| ID | Goal | Against |
|---|---|---|
| G-1 | Message and media confidentiality | ADV-1 … ADV-4, ADV-7 |
| G-2 | Message integrity and authenticity | ADV-2, ADV-4 |
| G-3 | Forward secrecy — compromise of current keys does not decrypt past traffic | ADV-3 … ADV-6 |
| G-4 | Post-compromise security — sessions self-heal after key compromise | ADV-3, ADV-4, ADV-6 |
| G-5 | Replay and reorder resistance | ADV-2, ADV-4 |
| G-6 | Participant deniability — authenticated to the peer, not cryptographically attributable to a third party | ADV-3, ADV-7 |
| G-7 | Metadata minimisation — the relay learns as little as is practical | ADV-3, ADV-4, ADV-7 |
| G-8 | Server-enforced single retrieval of one-view content | ADV-3 |
| G-9 | Peer IP address non-disclosure during calls | ADV-5 |

---

## 7. Explicit non-goals

Listing these is a security control in its own right: a guarantee the UI implies but the protocol does not provide is a vulnerability in the user's mental model.

- **NG-1 — Screenshots, screen recording, and second-camera capture by ADV-5.** Once a recipient holds a decryption key, retention is outside our control. Platform controls (`FLAG_SECURE`) raise the cost on Android; nothing prevents a photograph of the screen. **The UI must not claim otherwise.**
- **NG-2 — Endpoint malware.** A compromised client sees plaintext by definition (violates TA-1).
- **NG-3 — Traffic analysis.** v1 pads message and attachment lengths to buckets (PROTOCOL.md §7.3) but generates no cover traffic. Which bucket each message falls in, when it was sent, and how many were sent remain observable to ADV-1 and ADV-3.
- **NG-4 — Sender anonymity.** The relay learns the recipient of each envelope in order to route it. Sealed sender is deferred to a later phase and tracked as residual risk R-3.
- **NG-5 — Availability under DoS.** Rate limiting only; no capacity guarantees.
- **NG-6 — Recovery from total device loss.** No key escrow. Losing the device loses the message history. This is a deliberate trade against G-3.

---

## 8. Threat register

### Key agreement and identity

| ID | Threat | Mitigation |
|---|---|---|
| T-1 | Malicious relay serves an attacker-controlled identity key in a prekey bundle, enabling MITM | Safety numbers derived from both identity keys, comparable out of band (TA-4). Client pins the identity key on first contact and raises a hard warning on change. Key transparency log deferred → R-1 |
| T-2 | One-time prekey exhaustion forces fallback to signed-prekey-only X3DH, weakening initial-message forward secrecy | Client replenishes at a threshold; server rate-limits bundle fetches per requester; fallback is logged and surfaced to the client, never silent |
| T-3 | Replay of an initial X3DH message to create a duplicate session | Server and client both deduplicate on the sender's ephemeral public key; recipient rejects a repeated one-time prekey ID |
| T-4 | Signed prekey signature not verified, accepting an attacker's prekey | Ed25519 verification against the pinned identity key is mandatory before any DH; failure aborts session establishment |
| T-23 | ADV-8 records session establishment and later recovers every X25519 private key with a quantum computer, decrypting all recorded traffic | Hybrid PQXDH: `SK` also depends on an ML-KEM-768 shared secret (PROTOCOL.md §4). Every later root key chains from `SK` |
| T-24 | Downgrade: a malicious relay strips the PQ prekey from a bundle, or replays a v1 envelope, to force classical X3DH | Every bundle MUST carry a signed PQ prekey and clients abort otherwise; wire version 1 is rejected. There is no classical fallback |
| T-25 | KEM key confusion or re-encapsulation: a PQ prekey presented as another kind or id, or under another identity | PQ prekey signature covers context string, kind and id; ML-KEM binds the encapsulation key into the shared secret (PROTOCOL.md §1) |

### Session and message handling

| ID | Threat | Mitigation |
|---|---|---|
| T-5 | Message replay within an established session | Per-chain message counter; recipient rejects previously-seen `(chain_id, counter)` pairs within the skipped-key window |
| T-6 | Unbounded skipped-message key retention exhausts memory or extends the forward-secrecy window | `MAX_SKIP = 1000` per chain, checked before any state mutation; `MAX_STORED_SKIPPED = 2000` across the session, evicted oldest-first; entries expire after 7 days and are zeroised on eviction |
| T-7 | Ciphertext modification or truncation | AEAD over the full payload; associated data binds the header (sender identity, chain ID, counter) so headers cannot be swapped between messages |
| T-8 | Key material lingering in memory after use | Wrap all secrets in `Zeroize`/`ZeroizeOnDrop` types; never place them in `String` or `Vec<u8>` without the wrapper |
| T-22 | Forged ciphertext with an advanced counter desynchronises a session without breaking any cryptography | Decryption operates on a copy of the session state and commits only after the AEAD verifies; a failed decrypt leaves `rk`, chain keys, counters, and the skipped map unchanged |

### Attachments and one-view content

| ID | Threat | Mitigation |
|---|---|---|
| T-9 | Blob store enumeration reveals ciphertext volumes and sizes | 256-bit unguessable blob IDs; no list endpoint; authenticated fetch bound to the intended recipient |
| T-10 | Race condition allows two successful GETs on a one-view blob | Atomic compare-and-delete: a single `UPDATE … WHERE state = 'unread' RETURNING …` transaction, never read-then-delete |
| T-11 | Recipient device clock manipulation extends a disappearing-message timer | Timer starts at local view time on a monotonic clock; `sent_at_ms` is advisory only; loss of the monotonic reference (restart, reboot, tab discard) expires the content — fail closed. A server-attested timestamp is not constructible: the server cannot write into a payload it cannot read. See PROTOCOL.md §8.2 |
| T-12 | Decrypted media persisted to disk cache or OS thumbnail pipeline | Decrypt to an in-memory buffer, render from a blob URL typed by an allow-list (T-30), revoke and zeroise on dismissal; never hand the plaintext to a platform media API that caches |
| T-13 | Attachment key reuse across blobs | One random content encryption key per blob, generated at encrypt time, transported only inside the ratcheted message body |
| T-30 | A sender declares an attachment as `text/html` or `image/svg+xml`. Opened in its own tab ("Open image in new tab", "Open link in new tab"), the `blob:` document does not inherit the app's CSP, so the sender's script runs on the app's origin and can use the non-extractable storage key to decrypt every stored record | The client never gives the browser a sender's type: blobs are typed from an allow-list of inert raster image, audio and video types, and anything else becomes `application/octet-stream`, which browsers download rather than render (`web/js/media.js`; PROTOCOL.md §7.1). Proven in a browser by e2e step 4a, which fails on the old code |

### Real-time calls

| ID | Threat | Mitigation |
|---|---|---|
| T-14 | ICE candidate exchange discloses both peers' IP addresses | `iceTransportPolicy: 'relay'` enforced; client rejects any non-relay candidate. No TURN server means no call, never a direct fallback (PROTOCOL.md §13.5) |
| T-15 | SFU or TURN operator decrypts call media | SFrame (RFC 9605) on every frame in an encoded-transform worker. Each side's base key comes from a call secret it sends only inside the ratchet, never from DTLS or from anything a server supplies; one KID per sender and track kind; frames that fail authentication or replay a counter are dropped (PROTOCOL.md §13.2 to §13.4) |
| T-16 | TURN credential theft enables open relay abuse | Short-lived HMAC credentials (coturn `use-auth-secret`), issued per call, expiring in minutes |

### Platform and operational

| ID | Threat | Mitigation |
|---|---|---|
| T-17 | Push notification payload leaks message content to APNs/FCM | Push carries a wake signal only; zero message content, zero sender identity |
| T-18 | Platform cloud backup exfiltrates the local key store or message DB | Explicit backup exclusion (`allowBackup=false`, iCloud exclusion attributes); documented in the deployment guide |
| T-19 | Server logs retain routing metadata beyond operational need | No message-level logging; IP logs disabled at the reverse proxy; delivery records deleted on acknowledgement, undelivered envelopes and blobs after 30 days; tokens and blob recipients travel in headers, never URLs. Sealed sender (PROTOCOL.md §15): envelopes and blobs are stored without a sender, delivery frames carry none, and envelope bytes contain no sender identity or ratchet key, so a seized database shows recipients and times only |
| T-20 | Dependency compromise in the supply chain | `cargo-audit` and `cargo-deny` in CI as blocking checks; lockfile committed; SBOM generated per release |
| T-21 | Username enumeration via registration or lookup timing | Constant-time-ish uniform responses on lookup; per-IP rate limiting; accepted as low severity (A-7) |
| T-26 | A network attacker modifies the web client in transit and injects script that reads keys or plaintext | TLS 1.3 only, HSTS so browsers refuse plain HTTP after the first visit, and a CSP with no inline script, so injected markup cannot run. X25519MLKEM768 preferred, so recorded handshakes stay confidential (PROTOCOL.md §14.3). Does not cover the operator serving modified code (R-9) |
| T-27 | The relay impersonates a user to someone they have never talked to, by pairing the victim's real Ed25519 identity key with an X25519 key it controls in a first message. It completes PQXDH, the recipient pins the genuine signing key, and the safety number matches | The first message carries the victim's own signature binding the two keys (PROTOCOL.md §4.2 step 0, §6.2), checked before the key is used. The relay cannot forge it. Conformance item 22 |
| T-28 | The relay issues a sender certificate pairing a victim's username and signing key with an agreement key it controls, to impersonate the victim in a first message | The sealed block also carries the victim's own binding signature over the agreement key, which the relay cannot forge (PROTOCOL.md §15.5 step 5); pinned identities and safety numbers apply as before. The relay key is pinned on first use, so a swapped key is refused |
| T-29 | Garbage envelopes force trial decryption of every header against every session | Each trial is one 80-byte AEAD; the cost per envelope is bounded by sessions × (distinct skipped header keys + 2), and skipped keys are capped (T-6). The relay rate-limits sends per account (600 per minute) |
| T-31 | One client or account exhausts what the relay stores or hands out: challenges for arbitrary strings (up to the 1 MiB body limit, without an account), unlimited registration multiplying every per-account limit, attachment bytes (60 uploads of 25 MiB a minute, kept 30 days), TURN allocations (each credential allows 4 of coturn's shared 400), signed prekeys | Challenges only for names that could be registered. Per client network (IPv4 address or IPv6 /64): 10 registrations an hour, 60 challenges plus verifications a minute. Per account: 1 GiB of attachments a day, 30 TURN credentials an hour, 10 stored signed prekeys. The address comes from Caddy's `X-Forwarded-For` only when `TRUST_FORWARDED_FOR` is set, and is held in memory only until a minute after its window ends, and never written (T-19). Each limit has a test in `server/tests/abuse_limits.rs` that failed before it existed. What is left is R-11 |


---

## 9. The one-view guarantee, stated precisely

This feature attracts more overclaiming than any other, so it is specified exactly.

**What is enforced:** the relay permits exactly one successful retrieval of the ciphertext, then deletes it (T-10). The sending client deletes its copy on receipt of a view acknowledgement. The receiving client ratchets past the message key so it cannot be re-derived locally, and holds the plaintext in memory only (T-12).

**What is not enforced:** anything the recipient chooses to do with the plaintext once decrypted (NG-1). `FLAG_SECURE` on Android blocks the OS compositor from capturing, which is a real control against a casual recipient and no control at all against a determined one. iOS offers detection but not prevention. A camera pointed at a screen defeats all of it.

**Required UI language:** the interface describes this as "deleted after viewing," never as "the recipient cannot save this."

---

## 10. Residual risks

| ID | Risk | Why accepted for v1 | Retire in |
|---|---|---|---|
| R-1 | No key transparency; a malicious relay can attempt silent key substitution, detectable only by manual safety number comparison | KT requires a verifiable log and auditor infrastructure disproportionate to v1 | Phase 6 |
| R-2 | Single device per account; no session migration | Multi-device is the largest single source of protocol complexity and correctness bugs | v2 |
| R-3 | Relay learns the recipient of every envelope (NG-4) | Sealed sender requires delivery tokens and a separate anti-abuse design | Phase 6 |
| R-4 | Web client cannot prevent screen capture and depends on browser key storage rather than a hardware-backed keystore | Ships the product without app store friction; Android client closes the gap | Phase 6 |
| R-5 | Padding hides exact lengths, not size classes: an envelope shows which of eight buckets (256 B to 32 KiB) its message is in, a blob its size to within about 12%, and a `PreKeyEnvelope` is recognisable as a first message. Timing and volume are untouched (NG-3) | Constant-size messages or cover traffic would cost bandwidth and battery out of proportion to a 1:1 messenger. In practice almost all messages share the 256-byte bucket | Revisit with cover traffic, if ever |
| R-6 | No post-quantum post-compromise security. If ADV-8 also steals session state once, it can follow the session past DH-ratchet healing, because healing runs over X25519 | Needs an endpoint compromise *and* a quantum computer; an SPQR-style ratchet is research-grade work | Phase 7 |
| R-7 | Identity signatures are Ed25519 only, and `IK_sig` has no rotation path, so moving identities to ML-DSA needs a cross-signed rotation flow | Forging needs a quantum computer at the time of attack, so nothing recorded today becomes forgeable | Before NIST's 2030 deprecation date |
| R-8 | TURN sees call metadata: frame sizes and timing, and for video the first 10 bytes of key frames and 3 of delta frames, which reveal key-frame timing and the resolution | The VP8 depacketizer needs those bytes to find key frames. They are authenticated as SFrame metadata, so TURN can read them but not change them | Revisit with the SFrame RTP payload format |
| R-9 | The relay operator serves the web client, so a malicious or compelled operator (ADV-3, ADV-7) can give one user a modified client that leaks their keys. TLS cannot help: the operator holds the certificate. Nothing in the browser detects it | Every web-delivered E2EE client has this property. Native apps with reproducible builds, or a code-transparency log the browser checks, close it | With the Android client (R-4) |
| R-10 | Sealed sender protects what the relay keeps, not what it sees live. Sockets are authenticated, so a relay malicious at the moment of sending can record each envelope's sender; timing links a send to the delivery that follows it; first messages of one handshake share `EK_A` in clear | Hiding the sender from a live relay needs anonymous submission (no authenticated socket) and abuse controls without identity, a different design. What is closed is the stored record: ADV-3 and ADV-7 after the fact | Not planned |
| R-11 | Limits per address are coarse both ways: many addresses (a botnet, an IPv6 /48) get many budgets, and many people behind one address (carrier NAT, a campus) share one. Any account can fill another's mailbox (10,000 envelopes) and, under sealed sender, the relay cannot say which account did; draining one-time prekeys (T-2) likewise scales with accounts | NG-5: availability is rate limiting only. Stronger controls each change the product: proof of work or invitations at sign-up, or per-contact delivery tokens as Signal's unidentified-access keys do | Before open sign-up |

---

## 11. Review triggers

Re-open this document when any of the following occur:

- A new component enters the trust boundary
- A key is stored, transported, or derived in a way not described in §8
- The one-view or disappearing-message semantics change in any respect
- A dependency providing a primitive named in TA-3 is replaced
- Multi-device support is added — this invalidates large parts of §6
- Anyone proposes group messaging — see §1; this requires re-deriving the document from scratch, not amending it
- A conformance test is added, removed, or weakened

## 12. Corrections

- **T-11, v0.1 → v0.2.** The original mitigation specified a server-attested timestamp delivered inside the encrypted envelope. This is not constructible — the server cannot write into a payload it cannot read. Caught while writing PROTOCOL.md §8.2, before any implementation existed. Replaced with the monotonic-clock, fail-closed design.
- **§10, v0.2 → v0.3.** The original text stated "no password, no recoverable
  credential" without qualification. Implementing the server showed this to be
  too absolute: every endpoint past registration needs to identify its caller,
  and a per-request signature scheme requires its own replay defence that
  duplicates the challenge table. A short-lived session token was adopted
  instead, and §10 reworded to state precisely what the token is and what it
  does not grant. The substantive commitments — no password, no recovery, no
  escrow, no server-side ability to decrypt — are unchanged. Caught while
  writing the authenticated-caller extractor, before the token existed.
- **TA-3, T-23 to T-25, ADV-8, v0.3 → v0.4.** A cryptographic inventory
  (`CRYPTO-INVENTORY.md`) showed every recorded message was exposed to
  harvest-now-decrypt-later, because all key agreement was X25519 and ratchet
  public keys travel in clear headers. Session establishment became hybrid
  PQXDH before any deployment, so no migration was needed. The same review
  found the X3DH buffer reallocating and stranding key material (T-8),
  non-strict Ed25519 verification, and that T-20's CI claim had nothing behind
  it. All three fixed.
- **O-3 and T-15, v0.4 → v0.5.** Both said SFrame keys would be derived from
  the ratchet root. Implementing calls showed this does not work as written:
  the two parties' root keys advance at different moments (each DH ratchet
  step happens when a reply arrives), so at call time they generally do not
  share a root to derive from. Replaced with a per-call secret from each side,
  sent only inside the ratchet, which keeps the property T-15 actually needs
  (no key from DTLS or a server) and adds per-direction keys. Caught while
  writing the key schedule, before any call code existed. The same work added
  R-8: VP8 header bytes that must stay readable for RTP.
- **TA-5, v0.5 → v0.6.** TA-5 said TLS was defence in depth only, and that
  every confidentiality guarantee held with TLS stripped. That is true of the
  protocol and false of the web client: the browser fetches its code over the
  same connection, so without TLS a network attacker replaces the code and
  every guarantee with it. TA-5 now says where TLS is load-bearing; T-26
  records the in-transit attack and its mitigations, and R-9 the part no
  transport can fix, an operator serving modified code. Caught while writing
  the TLS deployment.
- **T-27, v0.7 → v0.8.** First messages carried the initiator's two
  identity keys with no signature binding them, and the responder never
  checked one. Bundles did, and the comment on `verify_binding` said clients
  MUST call it before using the agreement key, but the receiving path
  skipped it. A malicious relay could therefore impersonate any user to
  anyone they had not yet talked to, and safety-number comparison would not
  catch it, because the pinned signing key was the genuine one. Caught while
  designing sealed sender, reading how the responder learns who the sender
  is; confirmed with a test that succeeded against the old code. Fixed by
  carrying and checking the binding signature, with wire version 0x03 so
  older first messages are refused.
- **O-1 and the rationale for header encryption, v0.8 → v0.9.** NEXT.md
  argued header encryption would stop a future quantum computer attacking
  the ratchet through its visible public keys. It would not, and the ratchet
  does not need it: every root key is derived from the previous one,
  starting from the PQXDH secret, so recovering every X25519 output still
  yields no root key without that first one. CRYPTO-INVENTORY.md §5.1
  described the pre-PQXDH design and its reasoning was carried forward
  without rechecking. The real value of header encryption is metadata, and
  only once the relay no longer knows senders, so it was built together with
  sealed sender rather than alone. Caught when writing the spec, before any
  code.
- **T-12 and T-21, v0.9 → v0.10.** T-12 said decrypted media is rendered
  from a blob URL, as if a blob URL were inert. The type of that URL was the
  one the sender declared, and a `blob:` document opened in its own tab does
  not inherit the app's CSP, so any user could send an SVG or HTML
  attachment whose script, once opened that way, ran on the app's origin
  with use of the storage key. A browser probe decrypted a fresh account's
  stored keys this way. Now T-30. T-21 listed per-IP rate limiting as a
  mitigation and nothing implemented it; registration and authentication had
  no limit at all. Now T-31. Both found by working through a generic web-app
  audit checklist ("uploads not checked by real file type", "no rate limit
  on login") against this project, and fixed the same day. The pattern is
  the one O-1 showed: a mitigation written down is not a mitigation until
  something tests it.
- **T-31, the same day.** As merged, T-31 said a client's address was held
  for the length of its window. The limiter only pruned ended windows once it
  held 100,000 of them, so on a small relay an address stayed in memory until
  restart. Each window now carries its own length and ended ones are swept at
  most a minute later, with a test. Caught while writing the privacy page,
  which had to state the retention plainly.
