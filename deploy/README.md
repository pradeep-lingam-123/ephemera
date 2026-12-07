# Deploying ephemera

One host runs everything: Caddy for TLS, the relay with the web client,
Postgres, and coturn for calls. To run it from a laptop for a while
instead, see [Hosting from a laptop](#hosting-from-a-laptop). Not audited; see the status in the top-level
README before pointing real people at it.

```
browser ──TLS 1.3, X25519MLKEM768──▶ Caddy :443 ──HTTP──▶ relay :8080 ──▶ Postgres
   │                                                       (internal network only)
   └──UDP/TCP 3478 or TLS 5349, relay ports 49160–49200──▶ coturn (host network)
```

## Before you start

- **A domain** with an A record pointing at the host. Caddy gets the
  certificate from Let's Encrypt on first start, which needs ports 80 and
  443 reachable from the internet.
- **Firewall**, inbound: 80/tcp, 443/tcp, 3478/udp, 3478/tcp, 5349/tcp, and
  49160–49200/udp. Nothing else. Postgres and the relay are never published.
- **Docker** with the Compose plugin.

## Start

```sh
cp deploy/.env.example deploy/.env
# Fill in all four values. Secrets: openssl rand -base64 48
docker compose -f deploy/stack.yml up -d --build
```

Compose refuses to start if any value in `.env` is missing or empty. An
empty TURN secret would let anyone mint TURN credentials, so there are no
defaults.

The first build compiles the relay and the WebAssembly client and takes a few
minutes.

## Check it

From any machine with Go 1.24 or later:

```sh
go run deploy/tlscheck/main.go chat.example.org:443             # hybrid only
go run deploy/tlscheck/main.go -classical chat.example.org:443  # X25519 fallback
```

The first offers X25519MLKEM768 and nothing else, so it succeeds only if the
server negotiates the hybrid group. Against a server without it, it fails
with `handshake failure`.

Then the full two-browser run, which also asks Chromium which TLS group it
negotiated and fails unless it is X25519MLKEM768:

```sh
python3 web/tests/e2e.py https://chat.example.org
```

## Hosting from a laptop

For an evening's chat or a demo, the laptop can be the server: no domain,
no router changes, nothing to pay for. Tailscale Funnel gives the machine a
name under `ts.net` with a real certificate and carries two things from the
internet to it, over TLS that ends on the laptop, so Tailscale's relays
cannot read it:

```
browser ──TLS──▶ Funnel :443  ──▶ relay 127.0.0.1:8080
browser ──TLS──▶ Funnel :8443 ──▶ coturn 127.0.0.1:3478 (TURN, for calls)
```

It needs a Linux machine with Docker. On Windows, use a VirtualBox VM
(Ubuntu Server, NAT networking, 4 CPUs and 6 GB while it builds), not WSL:
turning WSL on can slow every other VirtualBox VM on the machine. Inside it:

```sh
curl -fsSL https://get.docker.com | sudo sh
curl -fsSL https://tailscale.com/install.sh | sh
sudo tailscale up                      # sign in, in a browser
git clone https://github.com/pradeep-lingam-123/ephemera.git && cd ephemera
sudo deploy/laptop.sh start            # first start builds: allow 15 to 30 minutes
```

The first `tailscale funnel` asks you, with a link, to allow HTTPS
certificates and Funnel for your tailnet. Allow both, then run
`sudo deploy/laptop.sh start` again. It ends by printing the address, such
as `https://ephemera.tail1234.ts.net`. `sudo deploy/laptop.sh stop` takes it
offline. Accounts and chats are kept for the next start, at the same address.

How it differs from `stack.yml`:

- Calls always use TURN over TLS on 8443, never UDP, so they carry a little
  more delay, and Funnel's bandwidth limits are Tailscale's and cannot be
  changed. Voice is the safe bet; video may struggle.
- TLS for the web client is Tailscale's, not Caddy's.
- Every visitor reaches the relay from one local address, so the
  per-address limits are shared: 30 sign ups an hour for everyone.
- coturn listens on 127.0.0.1 only and relays between the two callers on
  the loopback, so `laptop.yml` allows the single peer address 127.0.0.1
  out of the loopback range `turnserver.conf` denies.
- Anyone with the address can sign up while it is up, and the name is
  public in certificate transparency logs. The laptop must stay awake.

Rehearsed here without Tailscale: the relay and coturn 4.6.3 ran with
exactly these settings, behind a TLS-terminating TCP forwarder standing in
for Funnel on 443 and 8443, and every end-to-end check passed, including a
video call relayed over TLS on 8443 with every frame through SFrame. CI
starts this file's coturn and checks it listens on 127.0.0.1:3478 only.
Funnel itself is the untested part.

## What each piece is configured to do

**Caddy** (`Caddyfile`): TLS 1.3 only, X25519MLKEM768 preferred with X25519
as the fallback for older browsers, HSTS for a year, no `Server` header, no
access log. HTTP/3 is off. The relay's own Content Security Policy and other
headers pass through unchanged. TLS 1.3 signs the handshake transcript, so
an attacker cannot strip the hybrid key share from a browser that offered it.

**coturn** (`turnserver.conf`): credentials only from the relay's
`/v1/turn` (HMAC, ten minutes), and refuses to relay to any private,
loopback, link-local, carrier-grade NAT, documentation or multicast address.
That includes the cloud metadata address 169.254.169.254, so a credential
holder cannot use TURN to reach the host's own network. No NAT-discovery
responses, no version banner, no TCP relays, small per-call quotas.

**TURN over TLS** (`coturn-run.sh`): coturn also listens for `turns:` on
5349, for callers whose network blocks UDP or allows only TLS. Browsers check
the TURN server's certificate, so it uses the one Caddy obtains for the
domain. The script waits for that certificate, copies it where coturn can
read it (Caddy's key is root-only), starts coturn as `nobody`, and once a day
copies it again and sends `SIGUSR2`, on which coturn re-reads it, so renewals
arrive without a restart. TLS 1.2 is the floor, not 1.3: coturn 4.6.1 and
older cannot negotiate 1.3, and requiring it there leaves no protocol at all.
The pinned 4.6.3 negotiates 1.3. Port 443 would get through more firewalls
than 5349, but Caddy holds 443 on this address; it needs a second IP.

**Relay** (`relay.Dockerfile`): runs as an unprivileged user, serves only
the files the browser needs, and stores blobs in a named volume.

## Tested here, and not

The exact `Caddyfile` and `turnserver.conf` were run with Caddy 2.11.3 and
coturn 4.6.1:

- the browser negotiated TLS 1.3 with X25519MLKEM768 and every end-to-end
  check passed through Caddy, including a TURN-only call;
- TLS 1.2 and connections without SNI are refused;
- coturn refused 10.x, 172.16/12, 192.168/16, 100.64/10, 169.254.169.254
  and 127.x with 403 Forbidden IP.

TURN over TLS was tested with coturn 4.6.3 built from its release tag and the
same `coturn-run.sh`, using Caddy's certificate:

- a video call with the relay offering only `turns:` connected, both sides
  relaying over TLS, every frame through SFrame; with the CA removed from the
  browser's trust store the same call never connected, so browsers do check
  the TURN certificate;
- with all three URLs offered, the browser still chose UDP;
- TLS 1.3 negotiated, CBC ciphers refused, coturn running as `nobody`, a
  replaced certificate served after the next `SIGUSR2`, and a stop signal to
  the script ending coturn in about two seconds.

CI repeats the start-up inside the real `coturn/coturn:4.6.3` image.

The local test needs two coturn flags that must never be used in
production: `--allowed-peer-ip=127.0.0.1 --allow-loopback-peers`. The
exception covered 127.0.0.1 and nothing else.

Docker Hub was not reachable from where this was written, so the images
were never run there. CI covers that gap on every push: the `deploy` job
pulls both pinned images, validates the Caddyfile inside `caddy:2.11.3`,
checks that the stack refuses an empty TURN secret, and builds
`relay.Dockerfile`. What has not been done yet is running the whole stack on
a real host with a real domain. Do that once, then pin each image to its
digest.

## Things to know

- Both callers relay through the same coturn, so coturn sends media to its
  own public address. That needs the host to reach its own public IP, which
  most clouds allow. If calls connect but carry no media, check this first.
- `deploy/.env` and coturn's command line hold the TURN secret. Anyone with
  root on the host can read both; anyone with root on the host can also
  replace the web client, which is the larger problem (THREAT-MODEL.md R-9).
- Abuse limits (THREAT-MODEL.md T-31) need the real client address, so the
  relay takes it from the `X-Forwarded-For` header Caddy writes
  (`TRUST_FORWARDED_FOR=1` in `stack.yml`). Caddy 2.11.3 was checked to
  replace any value a client sends in that header. Never set it where clients
  can reach the relay without going through Caddy. The limits can be changed
  with `REGISTER_PER_HOUR` (default 10 per address), `AUTH_PER_MINUTE` (60)
  and `UPLOAD_BYTES_PER_DAY` (1 GiB per account). Addresses are held in
  memory until a minute after their window ends, and never written down.
- Back up the `pgdata` volume. It holds public keys, queued ciphertext and
  account names, never message content or private keys. Losing it loses
  undelivered messages and forces everyone to register again.
