# M1.7 Spike: NetBird Embedded Client

**Date:** 2026-12-09  
**Decision:** **GO** — proceed with NetBird conformance harness in M2–M3 and full driver integration in M4.

## Requirements checked

1. **Single-process userspace netstack (no TUN device, no root/capabilities):**
   - `github.com/netbirdio/netbird/client/embed` runs a userspace TCP/IP stack (`netstack`) inside the calling Go process with no kernel TUN device or elevated privileges.
   - No subprocess or local SOCKS port is required, preserving Alcatraz's single-process isolation model.
2. **Hard client-side inbound blocking:**
   - `embed.Options` exposes `BlockInbound: true` (equivalent to `--block-inbound`), which drops all incoming peer-to-peer and routed traffic regardless of NetBird management ACLs and disables inbound features (SSH, expose).
3. **Outbound dialing & control-plane configuration:**
   - `embed.Options` supports `DeviceName`, `SetupKey` (from `overlay.credentialsRef`), and `ManagementURL` (for self-hosted NetBird stacks in CI and homelabs).
   - `client.DialContext(ctx, network, addr)` dials peers through the embedded netstack.
4. **Lifecycle (`Close` / `Deregister`):**
   - `client.Stop(ctx)` maps cleanly to `Driver.Close(ctx)`.
   - NetBird does not expose an immediate logout API analogous to `tsnet`'s `LocalClient.Logout`; `Caps.Deregister` will be `false`, relying on NetBird's ephemeral setup key cleanup for ephemeral cells (as designed in the MVP plan).

## Risks & follow-ups for M2–M4

- **API churn:** Pin the exact `github.com/netbirdio/netbird` version in `go.mod` when integrating in M4 and isolate all NetBird imports inside `internal/driver/netbird`.
- **Overlay DNS & `Prefixes()`:** During M2/M3 conformance work, verify that `Resolve()` queries NetBird's embedded DNS without falling back to the host resolver, and verify `Prefixes()` accurately returns the NetBird overlay CIDR (`100.64.0.0/10` or management-assigned prefix).
- **Port-scan verification:** The M4 exit gate requires the conformance suite's inbound TCP port scan from a NetBird peer to find zero open ports when `BlockInbound: true`.
