#!/usr/bin/env bash
set -euo pipefail

race=()
if [[ "$(go env CGO_ENABLED)" != 0 ]]; then race=(-race); fi
go test "${race[@]}" -count=1 -skip '^TestNetBirdConformance$' ./internal/driver/netbird

if [[ -z "${ALCATRAZ_NETBIRD_URL:-}${ALCATRAZ_NETBIRD_SETUPKEY:-}${ALCATRAZ_NETBIRD_ECHO_HOST:-}" ]]; then
  echo "SKIP live NetBird (no control plane configured)" | tee -a "${GITHUB_STEP_SUMMARY:-/dev/null}"
  exit 0
fi
: "${ALCATRAZ_NETBIRD_URL:?}" "${ALCATRAZ_NETBIRD_SETUPKEY:?}" "${ALCATRAZ_NETBIRD_ECHO_HOST:?}"
log=$(mktemp)
trap 'rm -f "$log"' EXIT
go test "${race[@]}" -count=1 -v -run '^TestNetBirdConformance$' ./internal/driver/netbird | tee "$log"
grep -q '^--- PASS: TestNetBirdConformance ' "$log"
