#!/usr/bin/env bash
# Atomically install and verify host nftables egress/input isolation rules
# before bringing up the Alcatraz Docker Compose cell stack.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
NFT_FILE="${SCRIPT_DIR}/docker-user.nft"
COMPOSE_FILE="${SCRIPT_DIR}/docker-compose.yaml"
VERIFY_ONLY=0

for arg in "$@"; do
  case "$arg" in
    --verify-only)
      VERIFY_ONLY=1
      ;;
    *)
      echo "usage: $0 [--verify-only]" >&2
      exit 2
      ;;
  esac
done

if ! command -v nft >/dev/null 2>&1; then
  echo "error: nft (nftables) is required to enforce Docker Compose host egress isolation" >&2
  exit 1
fi

if [[ ! -f "$NFT_FILE" ]]; then
  echo "error: missing nftables policy file: $NFT_FILE" >&2
  exit 1
fi

if [[ "$VERIFY_ONLY" -eq 0 ]]; then
  echo "Installing host nftables rules from $NFT_FILE..."
  nft -c -f "$NFT_FILE"
  nft -f "$NFT_FILE"
fi

echo "Verifying active inet alcatraz-docker nftables table and chains..."
nft list table inet alcatraz-docker >/dev/null
nft list chain inet alcatraz-docker docker-user-egress >/dev/null
nft list chain inet alcatraz-docker docker-host-input >/dev/null

if [[ "$VERIFY_ONLY" -eq 1 ]]; then
  echo "OK: inet alcatraz-docker nftables rules are active."
  exit 0
fi

echo "Starting Docker Compose stack..."
docker compose -f "$COMPOSE_FILE" up -d

echo "Done. Run deploy/scripts/verify-egress-canary.sh to verify private, metadata, IPv6, and DNS egress boundaries."
