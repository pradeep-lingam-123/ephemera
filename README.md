# ephemera

A private, end-to-end encrypted 1:1 messaging service. Text, attachments,
recorded audio and video, real-time calls, and single-view messages.

**Status: Phases 1 to 5 complete, deployable.** Cryptographic core with
hybrid post-quantum session establishment, relay server, browser client and
end-to-end encrypted calls, all implemented and tested, with a deployment
stack in `deploy/`: TLS 1.3 with a hybrid post-quantum key exchange in front
of the relay, and a locked-down TURN server. Not audited, and not yet running
anywhere public. Do not use this for anything real.

## Documents

Read these before the code. They are normative; the code follows them.

- [`docs/THREAT-MODEL.md`](docs/THREAT-MODEL.md): what is protected, from
  whom, and explicitly what is not
- [`docs/PROTOCOL.md`](docs/PROTOCOL.md): wire format, key derivation,
  session state machine, calls, client state at rest
- [`docs/CRYPTO-INVENTORY.md`](docs/CRYPTO-INVENTORY.md): every primitive and
  key, its quantum exposure, and ADR-001 (hybrid post-quantum key agreement)
- [`NEXT.md`](NEXT.md): the single next action

## Design constraints

**Pairwise, permanently.** Every session is between exactly two identities.
There are no conversation IDs, no membership state, no group key agreement.
This is not a deferred feature. See `THREAT-MODEL.md` section 1.

**No hand-rolled primitives.** X25519, Ed25519, ML-KEM-768, HKDF, HMAC and
XChaCha20-Poly1305 come from the RustCrypto, dalek and libcrux ecosystems,
and AES-GCM from the browser's WebCrypto. What is implemented here is the
protocol on top: PQXDH, the Double Ratchet, the key lifecycle, SFrame keying
and the wire format.

**The core does no I/O.** `ephemera-core` is synchronous, with no
networking, persistence or async. That keeps it testable against
deterministic vectors, and it is why the same crate runs natively in the
conformance suite and as WebAssembly in the browser.

**The relay keeps no record of who sent anything.** Sealed sender: first
messages carry the sender's identity sealed under keys from the hybrid
handshake, ordinary messages have encrypted headers, and the recipient works
out the sender from the envelope itself. The relay stores and delivers
envelopes with no sender, so a seized database shows who received messages
and when, not who sent them. It still sees the authenticated socket at the
moment of sending.

**Lengths are padded.** Every message is padded to a power-of-two bucket
and every attachment with Padmé, so the relay sees size classes, not sizes.
A two-letter reply, a 200-character paragraph and a read receipt are the
same length on the wire.

**If a guarantee is missing, the feature is off.** No PQ prekey means no
session, not a classical one. No TURN server means no call, not a direct
connection. No encoded-transform support means no call, not unencrypted media.

## What the specifications caught

The documents were written before the code, and each phase found defects that
tests would not have. All are recorded in `THREAT-MODEL.md` §12.

`THREAT-MODEL.md` T-11 originally required a server-attested timestamp inside
the encrypted envelope, to stop a recipient extending a disappearing-message
timer by changing their clock. Writing `PROTOCOL.md` §8.2 showed this is not
constructible: the server cannot write into a payload it cannot read.
Replaced with a monotonic clock that fails closed.

T-22 came out of a code review after the suite was already green. Decryption
advanced the receiving chain before the AEAD verified, so forged ciphertext
with an inflated counter could desynchronise a session without breaking any
cryptography. Decryption now commits only on success, and conformance test 11
holds it to that.

The cryptographic inventory found every recorded message exposed to
harvest-now-decrypt-later, since all key agreement was X25519 and ratchet
keys travel in clear headers. Session establishment became hybrid PQXDH
before any deployment, so there was nothing to migrate. The same audit found
the X3DH buffer reallocating and stranding key material in freed memory.

Deploying showed the threat model overstated TLS. TA-5 called it defence
in depth only, but a web client downloads its code over that connection, so
without TLS a network attacker replaces the code and every guarantee with it.
TA-5 now says where TLS is load-bearing, and R-9 names what no transport can
fix: the operator who serves the client can serve a modified one.

Designing sealed sender turned up the most serious one. A first message
carried the sender's signing key and agreement key with nothing binding the
two, and the receiver never checked. A malicious relay could pair a user's
real signing key with an agreement key of its own and impersonate them to
anyone they had not yet talked to. Safety numbers would still match, because
they are computed from the genuine signing key. A test reproduced the attack
against the old code; first messages now carry the sender's own binding
signature, checked before anything else (T-27).

Calls were specified to derive SFrame keys from the ratchet root. Writing the
key schedule showed the two parties' root keys advance at different moments,
so at call time they generally do not share one. Each side now sends a
per-call secret inside the ratchet instead.

## Layout

    crates/ephemera-core/   PQXDH, Double Ratchet, content, safety numbers,
                            state encoding, SFrame key schedule. Pure computation.
    crates/ephemera-wire/   Envelope encoding. No crypto, no I/O.
    crates/ephemera-web/    Account and session management, compiled to
                            WebAssembly for the browser.
    server/                 Relay: axum, Postgres, object storage, TURN credentials.
    deploy/                 Caddy, coturn, Compose stack, relay image, tlscheck.
    web/                    Browser client: HTML, CSS and a thin JavaScript shell.
    docs/                   Normative specifications.

## Building and testing

Requires a current stable Rust toolchain and Postgres 16 for the relay tests
(`deploy/docker-compose.yml` starts one).

    DATABASE_URL=postgres://ephemera:devonly@127.0.0.1:5432/ephemera cargo test --workspace
    node --test web/tests/sframe.test.mjs web/tests/media.test.mjs

112 Rust tests pass: RFC 5869, RFC 7748, RFC 8032 and RFC 9605 vectors,
an ML-KEM-768 cross-check against a second implementation, wire-format round
trips and rejections, tests for all twenty-four conformance items in
`PROTOCOL.md` §11, and relay integration tests against a real database
(including ten concurrent fetches of a one-view blob, exactly one of which
succeeds, and two real clients exchanging sealed messages with no sender
stored or delivered, and every abuse limit in `server/tests/abuse_limits.rs`).
Node tests check the browser's SFrame worker against the same RFC vector, and
that no attachment type able to carry script reaches the browser.

`web/tests/e2e.py` drives two browsers through a real relay and TURN server:
first contact over PQXDH, sealed sender (no delivered frame may carry more
than an id and a body), receipts, padding (a two-letter reply and a
200-character paragraph must leave as identical envelopes), safety numbers,
an encrypted attachment, a hostile SVG attachment that must arrive as an
inert download, view-once, disappearing messages, a reload from
encrypted storage, and a video call that must connect through TURN only with
every frame passing through SFrame. See `web/tests/README.md`.

## Running the web client locally

Visitors without an account get a landing page (what ephemera does, how it
works, what it doesn't protect, and a sign up form). Anyone with an account goes
straight to their chats. The design system is in `web/style.css` and the page
sources in `web/design/`.

    web/build.sh                      # or web\build.ps1 on Windows
    WEB_DIR=web cargo run -p ephemera-server

Then open http://127.0.0.1:8080 in two browser profiles. Calls also need a
TURN server and `TURN_SECRET` / `TURN_URLS` set on the relay; the coturn
command is in `web/tests/README.md`.

## Deploying

`deploy/stack.yml` runs Caddy (TLS 1.3, X25519MLKEM768 preferred), the relay
with the web client, Postgres and coturn on one host. Calls reach TURN over
UDP, TCP or TLS, so they work on networks that allow only TLS. `deploy/README.md`
covers DNS, the firewall, and how to check the hybrid key exchange from
outside with `deploy/tlscheck`.

## What is not here yet

Cover traffic (padding hides lengths, not timing), anonymous submission
(sealed sender hides senders from what the relay keeps, not from a relay
watching live), key transparency, a post-quantum ratchet, multiple devices per
account, and native apps. The residual risks these leave open are listed in
`THREAT-MODEL.md` §10.
