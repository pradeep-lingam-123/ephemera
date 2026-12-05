# Next action

> Update this file at the end of every working session. One concrete action,
> with the file and the check that proves it.

## Right now

Retire the curve25519-dalek exception: move to curve25519-dalek 5,
x25519-dalek 3 and ed25519-dalek 3.

`deny.toml` and `.cargo/audit.toml` both carry RUSTSEC-2026-0620, the
AVX-512 scalar multiplication bug. It does not affect any build we make
today (the 4.x backend needs nightly), but an exception in the crate every
X25519 and Ed25519 operation runs on should not outlive its fix. Stable
releases exist as of 2026-12-05: curve25519-dalek 5.1.0, x25519-dalek 3.0.0,
ed25519-dalek 3.0.0.

Where: the workspace `Cargo.toml` pins all three. Expect API changes in
`crates/ephemera-core/src/keys.rs` (key generation takes an RNG), `x3dh.rs`
and `ratchet.rs` (`StaticSecret`, `diffie_hellman`), and the
`verify_strict` and `is_weak` calls on the relay (`server/src/auth.rs`,
`routes/accounts.rs`, `routes/keys.rs`). `rand_core` may move a major version with them, and
`OsRng` with it.

Watch for:

- **Wire compatibility.** Key and signature encodings are standardised and
  must not change. `crates/ephemera-core/tests/vectors.rs` has RFC 7748
  vectors for X25519 but none for Ed25519. Add RFC 8032 §7.1 vectors first,
  on the current version, so the upgrade is checked against them; both sets
  must then pass unchanged.
- **Zeroisation.** Check that `StaticSecret` and `SigningKey` still zeroise on
  drop under the new feature names (T-8).
- **WebAssembly.** The browser build uses getrandom's `js` feature; a new
  `rand_core` may need getrandom 0.3 and its `wasm_js` backend instead.

Proven by: `cargo deny check` and `cargo audit` pass with RUSTSEC-2026-0620
removed from both files, all 93 Rust tests and the browser end-to-end run
pass, and `Cargo.lock` holds no curve25519-dalek 4.x.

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
    (O-4)~~

## After that

- **Header encryption (O-1).** Hides `ratchet_pub` and counters from the
  relay, which also removes the clear-header HNDL exposure noted in
  CRYPTO-INVENTORY.md §5.1.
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
