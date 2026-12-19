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

if ! command -v python3 >/dev/null 2>&1; then
  echo "error: python3 is required for active rule verification" >&2
  exit 1
fi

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
  # Replacing the dedicated table in a single transaction avoids duplicate rules.
  install_rules() {
    echo "destroy table inet alcatraz-docker"
    cat "$NFT_FILE"
  }
  install_rules | nft -c -f -
  install_rules | nft -f -
fi

echo "Verifying active inet alcatraz-docker nftables table and chains..."
# Compare every hooked chain and rule in order, tolerating only harmless
# formatting differences and nft's reordering of anonymous address sets.
python3 - "$NFT_FILE" <<'PYTHON'
import pathlib
import re
import subprocess
import sys


def normalize(text):
    text = re.sub(r"#.*", "", text)
    text = " ".join(text.split())
    text = re.sub(r"\s*;\s*", ";", text)
    text = text.replace("related,established", "established,related")
    return re.sub(r"\{([^{}]*?/[^{}]*)\}",
                  lambda m: "{" + ",".join(sorted(x.strip() for x in m[1].split(","))) + "}",
                  text)


expected = pathlib.Path(sys.argv[1]).read_text()
actual = subprocess.check_output(
    ["nft", "-n", "-y", "list", "table", "inet", "alcatraz-docker"], text=True
)
if normalize(expected) != normalize(actual):
    sys.exit("Active nftables hooks or rules differ from the configured isolation policy")
PYTHON

if [[ "$VERIFY_ONLY" -eq 1 ]]; then
  echo "OK: inet alcatraz-docker nftables rules are active."
  exit 0
fi

echo "Starting Docker Compose stack..."
docker compose -f "$COMPOSE_FILE" up -d

echo "Done. Run deploy/scripts/verify-egress-canary.sh to verify private, metadata, IPv6, and DNS egress boundaries."
