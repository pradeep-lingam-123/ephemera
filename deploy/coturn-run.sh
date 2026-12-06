#!/bin/sh
# Start coturn for TURN over TLS with the certificate Caddy already obtains
# for the domain (PROTOCOL.md 13.5), and keep it current.
#
#   TURN_DOMAIN  the public domain
#   CERT_ROOT    Caddy's certificate directory (default /caddy/caddy/certificates)
#   RELOAD_SECS  how often to pick up a renewed certificate (default one day)
#
# Caddy writes its certificates as root, key mode 0600, and may obtain them
# after this container starts. So this script, running as root, waits for
# the certificate, copies the pair to a directory coturn owns, and starts
# coturn, which drops to nobody. Once a day it copies again and sends
# SIGUSR2, on which coturn re-reads its certificate and key ("Reloading TLS
# certificates and keys"). Re-reading an unchanged pair is harmless.
set -eu

: "${TURN_DOMAIN:?set TURN_DOMAIN}"
CERT_ROOT="${CERT_ROOT:-/caddy/caddy/certificates}"
RELOAD_SECS="${RELOAD_SECS:-86400}"
RUN_USER="${RUN_USER:-nobody}"
RUN_GROUP="${RUN_GROUP:-nogroup}"
TLS_DIR="${TLS_DIR:-/tmp/coturn-tls}"

# Newest certificate for the domain from any issuer Caddy used.
find_cert() {
    find "$CERT_ROOT" -type f -name "$TURN_DOMAIN.crt" -path "*/$TURN_DOMAIN/*" 2>/dev/null |
        xargs -r ls -t 2>/dev/null | head -n 1
}

install_pair() {
    crt="$(find_cert)"
    [ -n "$crt" ] || return 1
    key="${crt%.crt}.key"
    [ -s "$crt" ] && [ -s "$key" ] || return 1
    mkdir -p "$TLS_DIR"
    cp "$crt" "$TLS_DIR/cert.pem.new"
    cp "$key" "$TLS_DIR/key.pem.new"
    chown "$RUN_USER:$RUN_GROUP" "$TLS_DIR" "$TLS_DIR/cert.pem.new" "$TLS_DIR/key.pem.new"
    chmod 0600 "$TLS_DIR/key.pem.new"
    mv "$TLS_DIR/cert.pem.new" "$TLS_DIR/cert.pem"
    mv "$TLS_DIR/key.pem.new" "$TLS_DIR/key.pem"
}

until install_pair; do
    echo "coturn-run: waiting for a certificate for $TURN_DOMAIN under $CERT_ROOT" >&2
    sleep 5
done

turnserver "$@" \
    --cert="$TLS_DIR/cert.pem" --pkey="$TLS_DIR/key.pem" \
    --proc-user="$RUN_USER" --proc-group="$RUN_GROUP" &
pid=$!
trap 'kill -TERM "$pid" 2>/dev/null; wait "$pid"; exit 0' TERM INT

while kill -0 "$pid" 2>/dev/null; do
    sleep "$RELOAD_SECS" &
    wait $! || true
    if install_pair; then
        kill -USR2 "$pid" 2>/dev/null || true
    fi
done
wait "$pid"
