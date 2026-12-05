# Next action

> Update this file at the end of every working session. One concrete action,
> with the file and the check that proves it.

## Right now

Put the relay behind TLS that negotiates a hybrid post-quantum key exchange.

Everything the README describes now exists and is tested, but only on
`127.0.0.1`. TA-5 assumes TLS between client and relay, and the inventory
(CRYPTO-INVENTORY.md §2) still lists that link as "not started" and HNDL for
metadata: who talks to whom, when, and how much.

Write `deploy/Caddyfile` and add `caddy` and `coturn` services to
`deploy/docker-compose.yml`:

- Caddy terminates TLS for the relay and proxies `/v1/ws` as a WebSocket.
  Recent Caddy builds offer `X25519MLKEM768` by default; confirm it rather
  than assume it.
- Caddy must pass the relay's own CSP and security headers through untouched
  (PROTOCOL.md §14.2), not replace them.
- coturn with `use-auth-secret`, the same secret as the relay's
  `TURN_SECRET`, a small relay port range, and `denied-peer-ip` for private
  ranges so the TURN server cannot be used to reach the host's network.

Proven by: `web/tests/e2e.py https://<host>` passes against the deployed
stack, and a TLS handshake capture (or `openssl s_client -groups
X25519MLKEM768`) shows the hybrid group selected.

## Done

1. ~~Cryptographic core: X3DH, Double Ratchet, wire format~~ Phase 1
2. ~~Inventory fixes F-1 to F-8, CI with cargo-deny and cargo-audit~~ `28b8dbc`
3. ~~Hybrid post-quantum session establishment, PQXDH (ADR-001)~~ `2a94f0b`
4. ~~Relay: session tokens, prekey publication, atomic OPK and PQ consume~~ `2c33f98`
5. ~~Relay: WebSocket store-and-forward, one-view blobs~~ `6edbcf6`
6. ~~Browser client (Rust to WebAssembly), encrypted local storage~~ `28664f8`
7. ~~Calls: TURN only, SFrame keyed from the ratchet~~ `28664f8`

## After that

- **Bucketed padding (O-4, R-5).** Pad `Content` to size buckets before
  encryption. Cheap, and it closes the most obvious metadata leak after TLS.
- **Header encryption (O-1).** Hides `ratchet_pub` and counters from the
  relay, which also removes the clear-header HNDL exposure noted in
  CRYPTO-INVENTORY.md §5.1.
- **External review.** Before anyone relies on this, someone who did not
  write it should read PROTOCOL.md §4, §5 and §13 against the code.
- **Key transparency (R-1)** and the **post-quantum ratchet (O-6, R-6)** are
  research-sized. Do not start them before the three above.

## Notes to self

- The relay has no `ephemera-core` logic beyond decoding what routing needs.
  If you reach for more, what you are writing belongs on the client.
- The browser build needs `wasm32-unknown-unknown`. Where rustup cannot
  download it, `BUILD_STD=1 web/build.sh` builds std from `rust-src`.
- The end-to-end test needs a real TURN server. `turnserver` from coturn with
  `--allow-loopback-peers` works on one machine; see `web/tests/README.md`.
- Chrome needs the receive-side encoded transform attached when the
  transceiver is created. Waiting for `ontrack` is too late on the caller's
  side and the frames bypass the worker. `call.js` attaches at `addTrack`.
- Status online in the UI means prekeys are published. Going online first
  let a fast peer fetch an empty bundle and get a 404.
