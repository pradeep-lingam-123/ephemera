# Next action

> Update this file at the end of every working session. One concrete action,
> with the file and the check that proves it.

## Right now

Encrypt the ratchet header (O-1).

Every `RatchetMessage` carries `ratchet_pub`, `pn` and `n` in clear
(`crates/ephemera-wire/src/lib.rs`, `RatchetMessage`). Two problems follow.
The relay can link messages into chains and count them, and a recording
adversary with a future quantum computer gets every ratchet public key
(CRYPTO-INVENTORY.md §5.1, step 3). With headers encrypted under keys that
descend from the PQXDH secret, that adversary never sees a ratchet key at
all, so the classical DH ratchet keeps the hybrid handshake's post-quantum
protection for as long as the root chain does. That is most of what R-6
worries about, for a fraction of the cost of a post-quantum ratchet.

Reference: the Double Ratchet specification, section 4, "Double Ratchet with
header encryption": sending and receiving header keys `HKs`, `HKr` and next
header keys `NHKs`, `NHKr`, with `KDF_RK` producing the next header key
alongside each new chain key.

Decide while writing it, spec first (PROTOCOL.md §5, §6.3):

- **Initial header keys.** Derive them from the PQXDH secret with new HKDF
  `info` labels, one per direction, so the first message's header is already
  protected.
- **Header AEAD and nonce.** XChaCha20-Poly1305 with a random 24-byte nonce
  adds 40 bytes per message. A fixed overhead, so padding (§7.3) still gives
  equal envelope lengths per bucket, but recheck the 64 KiB ceiling test.
- **Trial decryption is a DoS surface.** The receiver tries skipped header
  keys, then `HKr`, then `NHKr`. Bound the attempts, and keep T-22: a forged
  header must leave all state unchanged.
- **Version bumps.** Wire `VERSION` 0x02 → 0x03, and `STATE_VERSION` 1 → 2 in
  `persist.rs`, since sessions gain header keys. Nothing is deployed, so no
  migration path is needed; say so in the spec.

Proven by: conformance tests that a header reveals nothing (two messages
with equal counters encrypt to different header bytes; the relay-side
decoder finds no 32-byte ratchet key), that out-of-order delivery across
ratchet steps still decrypts, and that a forged header changes no state; then
the browser end-to-end run.

## Needs you (GitHub settings and a server, not code)

- **Make CI blocking.** Turn on branch protection for `main` requiring the
  rust, web, deploy and supply-chain jobs. The supply-chain job failed on
  every push for weeks and nothing stopped a merge (CRYPTO-INVENTORY.md F-10).
- **Run the stack on a real host.** CI proves the images exist and the relay
  image builds, but `deploy/stack.yml` has not run end to end with a real
  domain. Do it, run `deploy/tlscheck` and `web/tests/e2e.py` against it,
  then pin every image to its digest.

## Done

1. ~~Cryptographic core: X3DH, Double Ratchet, wire format~~ Phase 1
2. ~~Inventory fixes F-1 to F-8, CI with cargo-deny and cargo-audit~~ `28b8dbc`
3. ~~Hybrid post-quantum session establishment, PQXDH (ADR-001)~~ `2a94f0b`
4. ~~Relay: session tokens, prekey publication, atomic OPK and PQ consume~~ `2c33f98`
5. ~~Relay: WebSocket store-and-forward, one-view blobs~~ `6edbcf6`
6. ~~Browser client (Rust to WebAssembly), encrypted local storage~~ `28664f8`
7. ~~Calls: TURN only, SFrame keyed from the ratchet~~ `28664f8`
8. ~~TLS 1.3 with X25519MLKEM768 in front of the relay; hardened coturn;
   deployable stack (`deploy/`)~~ `3f5034f`
9. ~~Supply chain: advisories patched, CI green~~ `10e8dd2`
10. ~~Padding: power-of-two buckets for messages, Padmé for attachments
    (O-4)~~ `96d5896`
11. ~~RFC 8032 vectors, then curve25519-dalek 5, x25519-dalek 3,
    ed25519-dalek 3; last advisory exception for dalek retired~~

## After that

- **External review.** Before anyone relies on this, someone who did not
  write it should read PROTOCOL.md §4, §5, §7.3 and §13 against the code.
- **TURN over TLS** on 443 for callers behind firewalls that block UDP and
  3478.
- **Key transparency (R-1)**, **code transparency for the web client (R-9)**,
  **cover traffic (R-5)** and the **post-quantum ratchet (O-6, R-6)** are
  research-sized. Do not start them before the items above.

## Notes to self

- The relay has no `ephemera-core` logic beyond decoding what routing needs.
  If you reach for more, what you are writing belongs on the client.
- The browser build needs `wasm32-unknown-unknown`. Where rustup cannot
  download it, `BUILD_STD=1 web/build.sh` builds std from `rust-src`.
- The end-to-end test needs a real TURN server. Locally, coturn with
  `deploy/turnserver.conf` plus `--allowed-peer-ip=127.0.0.1
  --allow-loopback-peers`; never in production. See `web/tests/README.md`.
- Against HTTPS, `E2E_INSECURE_TLS=1` accepts Caddy's local CA, and the test
  fails unless Chromium reports X25519MLKEM768.
- Compose resolves `${VAR:?}` across the whole file, even for services that
  are not started. That is why the dev file and `stack.yml` are separate.
- Chrome needs the receive-side encoded transform attached when the
  transceiver is created. Waiting for `ontrack` is too late on the caller's
  side and the frames bypass the worker. `call.js` attaches at `addTrack`.
- Status online in the UI means prekeys are published. Going online first
  let a fast peer fetch an empty bundle and get a 404.
- Padding is in `Content::encode`, so it cannot be forgotten by a caller,
  and `encode` runs before `session.encrypt`, so an oversized message fails
  without moving the ratchet. Keep that order.
- Keys are generated through `keys::random32` / `random_x25519`, never the
  dalek crates' `generate` / `random_from_rng`. Those take dalek's own
  `rand_core` version, which is what made the dalek 5 upgrade touch our RNG.
