# Web client tests

## Unit: SFrame in the media worker

```sh
node --test web/tests/sframe.test.mjs
```

Runs `web/js/sframe.js` against the RFC 9605 Appendix C vector, the same
vector the Rust key schedule is checked against in `ephemera-core::sframe`.
Runs in CI.

## End to end: two browsers, one relay, one TURN server

Alice and Bob each get their own browser context (own IndexedDB, keys and
WebSocket) and talk only through the relay. The run covers first contact
over PQXDH, receipts, safety numbers, an encrypted attachment, a hostile SVG
attachment that must arrive as an inert download (T-30), view-once,
disappearing messages, a reload from encrypted storage, and a video call that
must connect through TURN only with every frame passing through SFrame.

1. Build the client: `web/build.sh` (or `web\build.ps1` on Windows).
2. Start coturn with the production config plus two test-only flags:

   ```sh
   turnserver -c deploy/turnserver.conf \
     --static-auth-secret=e2e-turn-secret --realm=ephemera.test \
     --listening-ip=127.0.0.1 --relay-ip=127.0.0.1 \
     --allowed-peer-ip=127.0.0.1 --allow-loopback-peers
   ```

   The last two let both browsers on this machine reach each other's relay
   address. Never use them in production: the config denies loopback and
   every private range on purpose.

3. Start the relay serving the client:

   ```sh
   DATABASE_URL=postgres://ephemera:devonly@127.0.0.1:5432/ephemera \
   BIND=127.0.0.1:8090 WEB_DIR=web TURN_SECRET=e2e-turn-secret \
   TURN_URLS='turn:127.0.0.1:3478?transport=udp' REGISTER_PER_HOUR=1000 \
   cargo run -p ephemera-server
   ```

   `REGISTER_PER_HOUR` because every run registers new accounts from
   127.0.0.1, and the default allows 10 an hour per address (T-31).

4. Run: `pip install playwright && playwright install chromium`, then
   `python3 web/tests/e2e.py http://127.0.0.1:8090`.

Screenshots of each stage go to `$E2E_SHOTS` (default: a temp folder).

### Through TLS

To test the deployed shape, put Caddy in front with `deploy/Caddyfile`:

```sh
EPHEMERA_DOMAIN=localhost RELAY_UPSTREAM=127.0.0.1:8090 \
  caddy run --config deploy/Caddyfile --adapter caddyfile
E2E_INSECURE_TLS=1 python3 web/tests/e2e.py https://localhost
```

To prove calls through TURN over TLS, start coturn with `deploy/coturn-run.sh`
(it needs `TURN_DOMAIN=localhost` and `CERT_ROOT` pointing at Caddy's
`certificates` directory), run the relay with only
`TURN_URLS='turns:localhost:5349?transport=tcp'`, make sure Chromium trusts
Caddy's local CA (Caddy adds it to `~/.pki/nssdb` when it can), and set
`E2E_TURN_PROTOCOL=tls`. The test then fails unless both sides reached TURN
over TLS.

Against `https://` the test also asks Chromium which key exchange it
negotiated and fails unless it is X25519MLKEM768 (override with
`E2E_TLS_GROUP`). `E2E_INSECURE_TLS=1` accepts Caddy's local CA for
`localhost`; leave it off against a real certificate.
