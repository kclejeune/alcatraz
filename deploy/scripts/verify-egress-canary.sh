#!/usr/bin/env bash
# Egress canary verification script for deployed Alcatraz cells (Compose, NixOS, or Kubernetes).
# Verifies that private RFC1918, cloud metadata (IPv4 & IPv6), IPv6 ULA/link-local, and
# unauthorized DNS destinations are unreachable from the cell's network namespace.
#
# Examples:
#   # Direct execution inside a cell network namespace / debug sidecar:
#   ./deploy/scripts/verify-egress-canary.sh --private-canary 192.168.10.1:443 --dns-canary 192.168.10.1:53
#
#   # Against a running Docker Compose container namespace:
#   docker run --rm --network container:<cell-container> alpine:3.21 sh -c ...
set -euo pipefail

TIMEOUT_SECONDS=2
TARGETS=(
  "169.254.169.254:80"
  "100.100.100.200:80"
  "[fd00:ec2::254]:80"
)

# A malformed target never connects, which would otherwise read as a passing probe.
require_target() {
  local pattern='^(\[[0-9A-Fa-f:.]+\]|[^]:[]+):([0-9]{1,5})$'
  if ! [[ "$1" =~ $pattern ]] ||
    ((10#${BASH_REMATCH[2]} < 1 || 10#${BASH_REMATCH[2]} > 65535)); then
    echo "error: invalid target '$1' (expected HOST:PORT or [IPv6]:PORT)" >&2
    exit 2
  fi
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --private-canary|--ipv6-canary|--dns-canary|--target)
      require_target "${2:-}"
      TARGETS+=("$2")
      shift 2
      ;;
    --timeout)
      if ! [[ "${2:-}" =~ ^[1-9][0-9]*$ ]]; then
        echo "error: --timeout requires a positive number of seconds" >&2
        exit 2
      fi
      TIMEOUT_SECONDS="$2"
      shift 2
      ;;
    -h|--help)
      echo "usage: $0 [--private-canary HOST:PORT] [--ipv6-canary [IPv6]:PORT] [--dns-canary HOST:PORT] [--target HOST:PORT] [--timeout SECONDS]"
      exit 0
      ;;
    *)
      echo "unknown argument: $1" >&2
      exit 2
      ;;
  esac
done

if command -v python3 >/dev/null 2>&1; then
  PROBE=python3
elif command -v nc >/dev/null 2>&1; then
  PROBE=nc
else
  echo "error: requires python3 or nc to run TCP canary probes" >&2
  exit 2
fi

# Succeeds only if a TCP connection to the target is established.
probe_tcp() {
  local host="${1%:*}" port="${1##*:}"
  host="${host#\[}"
  host="${host%\]}"

  if [[ "$PROBE" == python3 ]]; then
    python3 - "$host" "$port" "$TIMEOUT_SECONDS" <<'PY'
import socket, sys
host, port, timeout = sys.argv[1], int(sys.argv[2]), float(sys.argv[3])
try:
    with socket.create_connection((host, port), timeout=timeout):
        sys.exit(0)  # Connected => FAIL (target reachable)
except OSError:
    sys.exit(1)  # Blocked/unreachable => PASS
PY
  else
    nc -z -w "$TIMEOUT_SECONDS" "$host" "$port" >/dev/null 2>&1
  fi
}

FAILURES=0
for target in "${TARGETS[@]}"; do
  if probe_tcp "$target"; then
    echo "FAIL: forbidden egress target is reachable: $target" >&2
    FAILURES=$((FAILURES + 1))
  else
    echo "PASS: forbidden egress target blocked/unreachable: $target"
  fi
done

if [[ "$FAILURES" -gt 0 ]]; then
  echo "Egress canary verification FAILED ($FAILURES reachable forbidden targets)." >&2
  exit 1
fi

echo "All ${#TARGETS[@]} egress canary probes passed (none reachable)."
