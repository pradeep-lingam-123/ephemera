# Next action

> Update this file at the end of every working session. One concrete action,
> with the file and the check that proves it.

## Right now

Write `docs/REVIEW.md`, a guide for the external review that every list in
this file ends with.

Nobody but the author has read this protocol against its code. A reviewer's
time is the scarce part, so the guide should let someone competent start
checking claims within an hour rather than spend a day finding their way.

What it needs:

- **Scope and stance.** What is claimed (THREAT-MODEL.md goals), what is
  explicitly not (non-goals, residual risks R-1 to R-10), and that the
  relay is assumed malicious.
- **The constructions that are ours, not published,** first in line:
  the sealing key and sealed block (PROTOCOL.md §15.4), call secrets inside
  the ratchet as SFrame base keys (§13.2), header keys combined with sealed
  sender for sender discovery (§5.8, §15.6). For each: the property claimed,
  the argument, and where it could break.
- **Claim → spec → code → test.** A table from each security claim to the
  spec section, the function that implements it, and the test that pins it,
  so a reviewer can check any row in isolation.
- **Past defects** (THREAT-MODEL.md §12) as a list of the kinds of mistake
  this project has already made: unbound keys (T-27), state mutated before
  authentication (T-22), reasoning carried forward without rechecking (O-1).
  A reviewer should look hardest where those patterns could recur.
- **How to run everything**, in one place.

Proven by: every row of the claims table names a test that exists and
passes (a small script can check the names), and someone reading only
REVIEW.md can run the full suite.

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
    delivers no sender~~ `5c6ce62`
14. ~~TURN over TLS on 5349 with Caddy's certificate~~ `0a8fe57`
15. ~~Audit against a 14-point web-app checklist: an attachment's declared
    type could run script on the app's origin (T-30); no limits on
    registration, authentication, upload bytes, TURN credentials or signed
    prekeys (T-31)~~ `e977125`
16. ~~Landing page and a restyled, dark client: Geist, Phosphor icons, scroll
    reveals, tagline and how-it-works animation, a privacy page, a branded
    404, a working phone layout~~ `11d5220`
17. ~~Hosting from a laptop through Tailscale Funnel (`deploy/laptop.sh`),
    rehearsed end to end with a stand-in for Funnel~~

## After that

- **The external review itself**, with REVIEW.md as its brief.
- **TURN on 443.** Gets through more firewalls than 5349, but Caddy holds 443
  on the one address; it needs a second IP, or an ALPN-routing front.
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
- coturn 4.6.1 (Ubuntu's package) cannot do TLS 1.3, and `no-tlsv1_2` there
  leaves no protocol at all, silently. 4.6.3 can. To test locally, build
  4.6.3 from its tag (cmake, libevent-dev, libssl-dev).
- Browsers validate TURN TLS certificates themselves; Playwright's
  `ignore_https_errors` does not cover them. Locally, Chromium must trust
  Caddy's CA in `~/.pki/nssdb`.
- A `blob:` document opened in its own tab does not inherit the page's CSP
  in Chromium. Never give a blob a type the sender chose.
- The app's CSP blocks `fetch()` of `blob:` URLs (`connect-src 'self'`), so a
  test cannot read a blob's type that way; open it in a tab instead.
- The landing page and the app share `index.html`; edit the templates in
  `web/design/`, then render. A full-page screenshot scrolls back to the top,
  so the tagline shows unlit there: test it mid-scroll.
- Funnel only offers ports 443, 8443 and 10000, and its HTTPS proxy only
  targets 127.0.0.1. TURN goes over `--tls-terminated-tcp=8443`.
