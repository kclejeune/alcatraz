# NetBird Embedded Client

| Field | Value |
| --- | --- |
| Date | 2026-12-09 |
| Status | Decided (go) |
| Target module | `github.com/netbirdio/netbird v0.85.0` (`client/embed`) |

This record preserves the original `2026-12-09` evaluation against `v0.85.0`. `go.mod` now pins
`github.com/netbirdio/netbird v0.85.2` using the same `circl` replace directive below.

## Decision

Use `github.com/netbirdio/netbird/client/embed` for the `netbird` driver. It satisfies Alcatraz's
single-process userspace netstack and hard inbound-blocking requirements without a subprocess or
local SOCKS proxy.

## Verified capabilities

- **Userspace netstack:** `embed.New` runs in netstack mode by default (`NoUserspace: false`),
  requiring no TUN device and no elevated privileges.
- **Client-side inbound blocking:** `embed.Options` exposes `BlockInbound: true` (drops all
  incoming peer and routed traffic regardless of NetBird ACLs), `BlockLANAccess: true`, and
  `DisableClientRoutes: true`.
- **State persistence:** leaving `StatePath` and `ConfigPath` empty keeps state in memory for
  ephemeral cells; setting them under the cell's `StateDirectory` persists identity for
  persistent cells.
- **Outbound dialing and shutdown:** `Client.Dial(ctx, network, addr)` dials TCP and UDP through
  the embedded netstack; `Client.Stop(ctx)` maps to `Driver.Close(ctx)`.
- **Deregistration limit:** NetBird's embedded client does not expose an immediate peer-logout
  RPC equivalent to Tailscale's `LocalClient.Logout`. `Caps.Deregister` is `false`, and ephemeral
  cells rely on NetBird ephemeral setup key cleanup when offline.

## Dependency caveat

`github.com/netbirdio/netbird v0.85.0` transitively imports `cunicu.li/go-rosenpass`, which
requires a `go.mod` replace directive:

```text
replace github.com/cloudflare/circl => codeberg.org/cunicu/circl v0.0.0-20230801113412-fec58fc7b5f6
```

Pin NetBird updates carefully and keep all NetBird imports isolated inside
`internal/driver/netbird`.
