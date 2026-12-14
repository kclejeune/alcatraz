# Overlay Drivers

Every Alcatraz overlay driver runs entirely in userspace inside the `cell` process. Drivers
implement a common Go interface (`internal/driver.Driver`) with four core guarantees:

- **Zero kernel footprint:** no TUN device, no host routes, and no `CAP_NET_ADMIN`.
- **Dialer by default.** Only Tailscale and NetBird support the opt-in overlay listener.
- **Overlay-only DNS:** `Resolve()` uses the overlay's own resolver or static `hosts` map and
  never falls back to the host system resolver.
- **Prefix enforcement:** `driver.Dialer` checks every resolved IP against `Driver.Prefixes()`
  before dialing and rejects anything outside with `ErrOutsideOverlayPrefixes`.

```mermaid
flowchart TD
    Route["Declared Route (host:port)"] --> Resolve["Driver.Resolve (overlay DNS / static hosts)"]
    Resolve --> Check{"IP inside Driver.Prefixes()?"}
    Check -->|"No (LAN / metadata IP)"| Reject["Reject: ErrOutsideOverlayPrefixes"]
    Check -->|"Yes"| Stack["Userspace Netstack (tsnet / wireguard-go / netbird)"]
    Stack --> Peer["Remote Overlay Upstream"]
```

| Driver | Dialer | Overlay listener | Name source | Explicit logout |
| --- | --- | --- | --- | --- |
| Tailscale or Headscale | Yes | Yes | Peer map | Yes |
| WireGuard | Yes | No | Static hosts | Remote removal |
| NetBird | Yes | Yes | Static hosts | Provider cleanup |

Dialers support all [route protocols](protocols.md). Listener cells exclude UDP and HTTP/3.
Use the [auth matrix](authentication.md) to choose a mode for the protocol.
A static host entry means configured. Reachability requires an independent check.

## Tailscale and Headscale (`driver: tailscale`)

Uses `tailscale.com/tsnet` in userspace netstack mode.

```yaml
overlay:
  driver: tailscale
  credentialsRef:
    name: partner-ts-authkey
    key: authkey
  tailscale:
    hostname: homelab-proxy
    controlURL: https://headscale.example.com # omit for Tailscale SaaS
    tags:
      - tag:guest-proxy
```

### Behavior and isolation

- In dialer mode sets `ShieldsUp = true`, `RouteAll = false`, and clears exit node preferences via `EditPrefs`
  before marking the cell ready.
- Matches peer DNS names, then unique short DNS names, then unique hostnames. Arbitrary
  split DNS and advertised subnets are outside this resolver's scope.
- Prefixes are fixed to `100.64.0.0/10` and `fd7a:115c:a1e0::/48`.
- `Caps.Deregister` is `true`: calls `LocalClient.Logout` on ephemeral shutdown and on
  `cell deregister`.
- Verified with a live Headscale conformance test (`test/conformance/run-headscale.sh`) that scans
  the cell from a second peer and confirms zero reachable ports.

## WireGuard (`driver: wireguard`)

Uses `golang.zx2c4.com/wireguard` (`wireguard-go`) paired with `tun/netstack` in pure userspace.

```yaml
overlay:
  driver: wireguard
  credentialsRef: { name: lab-wg-key }
  wireguard:
    addresses: [10.44.0.2/24]
    mtu: 1420
    peers:
      - publicKey: "<base64-peer-pubkey>"
        presharedKeyRef:
          name: lab-wg-psk
        endpoint: vpn.example.net:51820
        allowedIPs:
          - 10.44.0.0/24
        persistentKeepalive: 25 # seconds
    hosts:
      nas.lab: 10.44.0.7
```

### Validation rules

- **No default routes:** `0.0.0.0/0` and `::/0` in `allowedIPs` are rejected at validation time so
  `Prefixes()` never degenerates into an unrestricted dialer.
- **Static `hosts` map:** `hosts` is the only hostname source for the WireGuard driver. Every
  mapped IP must fall inside at least one peer's `allowedIPs`. `Resolve()` never falls back to
  system DNS.
- **Peer `endpoint` resolution:** a peer `endpoint` specified as a hostname is resolved once at
  startup via the host resolver because it is a public underlay address outside the overlay.
  Endpoints must include a numeric port and contain no whitespace or newlines (preventing UAPI
  injection).
- **Deregistration:** WireGuard has no control-plane logout RPC (`Caps.Deregister` is `false`).
  Revoking a peer is done on the remote peer's configuration.

## NetBird (`driver: netbird`)

Uses `github.com/netbirdio/netbird/client/embed` in userspace netstack mode.

```yaml
overlay:
  driver: netbird
  credentialsRef:
    name: partner-nb-setupkey
    key: setupkey
  netbird:
    deviceName: alcatraz-nb
    hosts: { api.example: 100.64.0.10 }
    managementURL: https://api.netbird.io # or self-hosted management URL
```

### Behavior and isolation

- In dialer mode runs `embed.New` with `BlockInbound: true`, `BlockLANAccess: true`, and
  `DisableClientRoutes: true`, dropping all incoming peer traffic regardless of remote NetBird
  ACLs.
- Leaves `StatePath` and `ConfigPath` unset for ephemeral cells (in-memory state) and sets them
  under `--state-dir` for persistent cells.
- `Prefixes()` returns `100.64.0.0/10` (NetBird CGNAT range).
- `Caps.Deregister` is `false`: NetBird's embedded client does not expose an immediate peer logout
  RPC; ephemeral cells rely on NetBird ephemeral setup key cleanup after `Close()`.

For implementation details and the `go.mod` `circl` replace note, see the
[NetBird Embedded Client Evaluation](../spikes/netbird-embed.md).
