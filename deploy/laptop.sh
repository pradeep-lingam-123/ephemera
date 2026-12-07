#!/bin/sh
# Host ephemera from this machine for a while, through Tailscale Funnel.
#
#   sudo deploy/laptop.sh start    build if needed, start, publish, print the address
#   sudo deploy/laptop.sh stop     unpublish and stop; accounts and chats are kept
#   sudo deploy/laptop.sh status
#
# Needs Docker with Compose, and Tailscale installed and signed in
# (sudo tailscale up). The first start asks you to allow HTTPS certificates
# and Funnel for your tailnet, in a browser. See deploy/README.md,
# "Hosting from a laptop".
set -eu

here=$(cd "$(dirname "$0")" && pwd)
env_file="$here/.env.laptop"

die() { echo "laptop.sh: $*" >&2; exit 1; }
compose() { docker compose -f "$here/laptop.yml" --env-file "$env_file" "$@"; }

# This machine's name under ts.net, without the final dot.
domain() {
  tailscale status --json 2>/dev/null | python3 -c '
import json, sys
try:
    print(json.load(sys.stdin)["Self"]["DNSName"].rstrip("."))
except Exception:
    pass'
}

start() {
  command -v docker >/dev/null || die "Docker is not installed."
  command -v tailscale >/dev/null || die "Tailscale is not installed."
  command -v python3 >/dev/null || die "python3 is needed to read Tailscale's status."
  name=$(domain)
  [ -n "$name" ] || die "Tailscale is not signed in. Run 'sudo tailscale up' first."

  # Secrets are made once and kept, so accounts survive a restart.
  if [ ! -f "$env_file" ]; then
    command -v openssl >/dev/null || die "openssl is needed to make the secrets."
    umask 077
    printf 'TURN_SECRET=%s\nPOSTGRES_PASSWORD=%s\n' \
      "$(openssl rand -hex 32)" "$(openssl rand -hex 32)" > "$env_file"
  fi

  echo "Starting ephemera as $name (the first start builds it, which takes a while)..."
  EPHEMERA_DOMAIN=$name compose up -d --build

  printf 'Waiting for the relay'
  i=0
  until curl -fsS http://127.0.0.1:8080/health/ready >/dev/null 2>&1; do
    i=$((i + 1))
    [ "$i" -le 60 ] || { echo; compose logs --tail=30 relay; die "the relay did not become ready."; }
    printf '.'
    sleep 2
  done
  echo " ready."

  # The web client and API on 443; TURN for calls on 8443, TLS ended here.
  tailscale funnel --bg --https=443 http://127.0.0.1:8080
  tailscale funnel --bg --tls-terminated-tcp=8443 tcp://127.0.0.1:3478

  echo
  echo "ephemera is live at https://$name"
  echo "Send that address to the person you want to talk to. Stop with: sudo deploy/laptop.sh stop"
}

stop() {
  tailscale funnel reset || true
  if [ -f "$env_file" ]; then
    EPHEMERA_DOMAIN=stopped compose down
  fi
  echo "ephemera is offline. Accounts and chats are kept for next time."
}

status() {
  tailscale funnel status || true
  [ -f "$env_file" ] && EPHEMERA_DOMAIN=status compose ps
}

case "${1:-}" in
  start) start ;;
  stop) stop ;;
  status) status ;;
  *) echo "usage: $0 start|stop|status" >&2; exit 2 ;;
esac
