#!/usr/bin/env bash
set -euo pipefail

COMPOSE_FILE="test/conformance/docker-compose.yaml"

cleanup() {
  docker compose -f "$COMPOSE_FILE" down -v >/dev/null 2>&1 || true
}
trap cleanup EXIT

docker compose -f "$COMPOSE_FILE" up -d headscale

echo "Waiting for Headscale..."
for _ in $(seq 1 30); do
  if curl -fsS http://127.0.0.1:8080/health >/dev/null 2>&1; then
    break
  fi
  sleep 1
done

docker compose -f "$COMPOSE_FILE" exec -T headscale headscale users create conformance -o json >/dev/null
KEY_JSON=$(docker compose -f "$COMPOSE_FILE" exec -T headscale headscale preauthkeys create --user conformance --reusable --expiration 1h -o json)
AUTHKEY=$(printf '%s' "$KEY_JSON" | grep -o '"key"[[:space:]]*:[[:space:]]*"[^"]*"' | head -n1 | sed 's/.*"key"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/')
if [ -z "$AUTHKEY" ]; then
  echo "Failed to parse auth key from: $KEY_JSON" >&2
  exit 1
fi

ALCATRAZ_HEADSCALE_URL="http://127.0.0.1:8080" \
ALCATRAZ_HEADSCALE_AUTHKEY="$AUTHKEY" \
go test -v ./internal/driver/tailscale/...
