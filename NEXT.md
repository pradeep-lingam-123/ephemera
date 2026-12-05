# Next action

> Update this file at the end of every working session. One concrete action,
> with the file and the check that proves it.

## Right now

Pad every `Content` to a size bucket before it is encrypted (O-4, R-5).

With TLS in place, ciphertext length is the most obvious thing left that the
relay and anyone watching it can read. A 2-byte "ok" and a 900-byte
paragraph produce envelopes of visibly different sizes, and receipts and
call signalling have recognisable lengths of their own.

Where: `crates/ephemera-core/src/content.rs`. `Content::encode` writes an
18-byte header, `body_len` and the body; `Content::decode` rejects any
input whose length is not exactly `18 + body_len`. Padding goes after the
body, so `body_len` already tells the receiver where the real body ends.

Decide while writing it:

- **Buckets.** Powers of two from 256 bytes up to the 64 KiB envelope
  ceiling (`ephemera-wire` `MAX_ENVELOPE`), or Padmé (at most 12% overhead,
  leaks O(log log n) bits)? Remember the ratchet header and AEAD tag sit
  outside the padded part.
- **Decode.** Accept trailing bytes only if they are all zero, so a
  malformed message is still rejected rather than silently truncated.
- **Attachments.** Blob ciphertext lengths leak too (`plaintext_len` is
  inside the descriptor, but the stored object is not padded). Same buckets,
  or a separate scheme for large files?
- **Spec first.** PROTOCOL.md §7 gains a padding rule and §11 a conformance
  item; THREAT-MODEL.md R-5 changes from "no padding" to what is left.

Proven by: a test showing that "ok" and a 200-character message produce
envelopes of identical length, and that a non-zero padding byte is rejected.

## Done

1. ~~Cryptographic core: X3DH, Double Ratchet, wire format~~ Phase 1
2. ~~Inventory fixes F-1 to F-8, CI with cargo-deny and cargo-audit~~ `28b8dbc`
3. ~~Hybrid post-quantum session establishment, PQXDH (ADR-001)~~ `2a94f0b`
4. ~~Relay: session tokens, prekey publication, atomic OPK and PQ consume~~ `2c33f98`
5. ~~Relay: WebSocket store-and-forward, one-view blobs~~ `6edbcf6`
6. ~~Browser client (Rust to WebAssembly), encrypted local storage~~ `28664f8`
7. ~~Calls: TURN only, SFrame keyed from the ratchet~~ `28664f8`
8. ~~TLS 1.3 with X25519MLKEM768 in front of the relay; hardened coturn;
   deployable stack (`deploy/`)~~

## After that

- **Make CI blocking.** Turn on branch protection for `main` requiring the
  rust, web, deploy and supply-chain jobs. The supply-chain job failed on
  every push for weeks and nothing stopped a merge (CRYPTO-INVENTORY.md F-10).
- **Retire the dalek exception.** Move to curve25519-dalek 5 (x25519-dalek 3,
  ed25519-dalek 3) and delete RUSTSEC-2026-0620 from `deny.toml` and
  `.cargo/audit.toml`.
- **Run the stack on a real host.** CI proves the images exist and the
  relay image builds, but `deploy/stack.yml` has not yet run end to end with
  a real domain. Do it, run `deploy/tlscheck` and `web/tests/e2e.py` against
  it, then pin every image to its digest.
- **Header encryption (O-1).** Hides `ratchet_pub` and counters from the
  relay, which also removes the clear-header HNDL exposure noted in
  CRYPTO-INVENTORY.md §5.1.
- **External review.** Before anyone relies on this, someone who did not
  write it should read PROTOCOL.md §4, §5 and §13 against the code.
- **TURN over TLS** on 443 for callers behind firewalls that block UDP and
  3478.
- **Key transparency (R-1)**, **code transparency for the web client (R-9)**
  and the **post-quantum ratchet (O-6, R-6)** are research-sized. Do not
  start them before the items above.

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
