#!/usr/bin/env bash
set -euo pipefail

# NetBird driver conformance test runner.
# Runs unit & isolation-invariant conformance checks for the embedded NetBird
# driver (BlockInbound, BlockLANAccess, DisableClientRoutes, prefix enforcement).
# When NETBIRD_SETUP_KEY and NETBIRD_MANAGEMENT_URL are provided, also runs the
# live embedded client conformance test against that NetBird control plane.

RACE_FLAG=""
if [[ "$(go env CGO_ENABLED)" != "0" ]]; then
  RACE_FLAG="-race"
fi

echo "==> Running NetBird driver conformance tests"
go test ${RACE_FLAG} -count=1 -v ./internal/driver/netbird/...

if [[ -n "${NETBIRD_SETUP_KEY:-}" ]]; then
  echo "==> Running live NetBird conformance against ${NETBIRD_MANAGEMENT_URL:-https://api.netbird.io}"
  NETBIRD_LIVE_TEST=1 go test ${RACE_FLAG} -count=1 -v -run TestLiveNetBird ./internal/driver/netbird/...
else
  echo "==> Skipping live NetBird dial test (set NETBIRD_SETUP_KEY to enable)"
fi
