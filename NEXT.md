# Next action

> Update this file at the end of every working session. One concrete action,
> with the file and the check that proves it.

## Right now

Offer TURN over TLS, so calls work behind firewalls that block UDP and port
3478.

Calls are TURN-only by design (T-14), so a caller whose network allows only
HTTPS cannot call at all today. coturn can listen for TURN over TLS
(`turns:`) on 5349, or on 443 if that port is free on its own address.

Where: `deploy/turnserver.conf` (`tls-listening-port`, `cert`, `pkey`,
`cipher-list`, `no-tlsv1`, `no-tlsv1_1`), `deploy/stack.yml` (mount the
certificate Caddy already obtains for the domain, read-only, from the
`caddy_data` volume), and the relay's
`TURN_URLS` (add `turns:<domain>:5349?transport=tcp`). The browser needs no
change: it uses whatever URLs `/v1/turn` returns.

Decide while writing it:

- **Certificate sharing.** Mounting Caddy's certificate couples the two
  services' renewals. Find out how coturn picks up a renewed certificate
  (reload signal, restart, or periodic re-read) before relying on it.
- **TLS versions and groups.** TLS 1.2 and up for TURN, since older TURN
  clients exist, but browsers are the only clients here, so 1.3 only may be
  fine. Check what coturn's OpenSSL build offers for X25519MLKEM768.

Proven by: a call in the end-to-end run with the browser forced onto
`turns:` only (TURN URL list without `turn:`), and `deploy/tlscheck` or
`openssl s_client` against port 5349.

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
    ed25519-dalek 3; last advisory exception for dalek retired~~ `02fa72c`
12. ~~Fix: identity binding in first messages (T-27)~~ `cca31bd`
13. ~~Sealed sender with encrypted headers (O-1): the relay stores and
    delivers no sender~~

## After that

- **External review.** Before anyone relies on this, someone who did not
  write it should read PROTOCOL.md §4, §5, §7.3, §13 and §15 against the
  code. §15.4 (the sealing key) is this project's own construction, not a
  published one, so it deserves the closest look.
- **Key transparency (R-1)**, **code transparency for the web client (R-9)**,
  **cover traffic (R-5)**, **anonymous submission (R-10)** and the
  **post-quantum ratchet (O-6, R-6)** are research-sized. Do not start them
  before the items above.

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
- Check the reasoning, not only the code. Header encryption was justified in
  this file by an HNDL argument that did not hold after PQXDH (THREAT-MODEL.md
  §12). Spec first caught it before any code was written.
- Senders are found by header key (`SessionState::recognises`) or by
  unsealing; never take a name from the relay. A header can open under a
  skipped key's header key and still be new: use a skipped key only when
  `(HK, n)` is stored.
- The relay key lives in the relay's database (`relay_keys`), created on
  first start. Clients pin it. Losing the database means a new key, and
  every client refusing it (`relay_key_changed`) until reset.
