# Overlay Drivers

An overlay driver is the in-process adapter that connects a `cell` to Tailscale, Headscale,
WireGuard, or NetBird through a userspace network stack. Every driver implements
`internal/driver.Driver` and enforces these isolation invariants:

- **Zero kernel footprint:** runs in userspace without a TUN device, host route changes, or
  `CAP_NET_ADMIN`.
- **Dialer by default:** drivers block inbound overlay traffic unless `spec.role: overlay-listener`
  is explicitly configured (supported on Tailscale and NetBird only).
- **Overlay-only DNS:** hostname resolution (`Driver.Resolve`) queries only the overlay's resolver
  or static `hosts` map and never falls back to the host system resolver.
- **Prefix enforcement:** `driver.Dialer` checks every resolved IP against `Driver.Prefixes()`
  before dialing and rejects any address outside those ranges (`ErrOutsideOverlayPrefixes`).

Every outbound dial passes through this prefix check before touching the userspace netstack:

```mermaid
flowchart TD
    Route["Declared Route (host:port)"] --> Resolve["Driver.Resolve (overlay DNS / static hosts)"]
    Resolve --> Check{"IP inside Driver.Prefixes()?"}
    Check -->|"No (LAN / metadata IP)"| Reject["Reject: ErrOutsideOverlayPrefixes"]
    Check -->|"Yes"| Stack["Userspace Netstack (tsnet / wireguard-go / netbird)"]
    Stack --> Peer["Remote Overlay Upstream"]
```

_`driver.Dialer` rejects any resolved address outside the driver's declared overlay prefixes
before opening a netstack socket, preventing poisoned overlay DNS from reaching LAN or cloud
metadata IPs._

## Driver capability matrix

| Driver                      | Dialer | Overlay listener | Name resolution                       | Explicit logout (`Caps.Deregister`) | Allowed prefixes                       |
| --------------------------- | ------ | ---------------- | ------------------------------------- | ----------------------------------- | -------------------------------------- |
| `tailscale` (and Headscale) | Yes    | Yes              | Peer map (FQDN, short name, hostname) | Yes (`LocalClient.Logout`)          | `100.64.0.0/10`, `fd7a:115c:a1e0::/48` |
| `wireguard`                 | Yes    | No               | Static `hosts` map only               | No (remove peer remotely)           | Union of peer `allowedIPs`             |
| `netbird`                   | Yes    | Yes              | Static `hosts` map                    | No (ephemeral setup key cleanup)    | `100.64.0.0/10`                        |

Dialer cells support all [route protocols](protocols.md); `overlay-listener` cells exclude UDP
and HTTP/3. See [Authentication](authentication.md) to match an inbound auth mode to each
protocol. Static `hosts` entries are not probed at startup; verify peer reachability independently.

## Tailscale and Headscale (`driver: tailscale`)

Uses `tailscale.com/tsnet` in userspace netstack mode:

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

- **Inbound blocking:** in `dialer` mode, sets `ShieldsUp = true`, `RouteAll = false`, and clears
  exit-node preferences via `EditPrefs` before reporting ready.
- **Name resolution:** matches peer DNS FQDNs, then unique short DNS names, then unique hostnames.
  Arbitrary split DNS and advertised subnet routes are outside this resolver's scope.
- **Prefixes:** fixed to `100.64.0.0/10` and `fd7a:115c:a1e0::/48`.
- **Deregistration:** `Caps.Deregister` is `true`; calls `LocalClient.Logout` on ephemeral
  shutdown and on `cell deregister`.
- **Conformance verification:** `test/conformance/run-headscale.sh` scans the cell from a second
  peer on a live Headscale instance and asserts zero reachable ports.

## WireGuard (`driver: wireguard`)

Uses `golang.zx2c4.com/wireguard` (`wireguard-go`) paired with `tun/netstack` in userspace:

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

- **No default routes:** validation rejects `0.0.0.0/0` and `::/0` in `allowedIPs` so `Prefixes()`
  never expands into an unrestricted dialer.
- **Static `hosts` map:** `hosts` is the only hostname source for WireGuard. Every mapped IP must
  fall inside at least one peer's `allowedIPs`; `Resolve()` never falls back to system DNS.
- **Peer `endpoint` resolution:** hostname endpoints resolve once at startup via the host resolver
  because they are public underlay addresses outside the overlay. Endpoints must include a numeric
  port and contain no whitespace or newlines (preventing injection into WireGuard's text-based
  UAPI configuration interface).
- **Deregistration:** WireGuard has no control-plane logout RPC (`Caps.Deregister` is `false`).
  Revoke peer access on the remote WireGuard peer.

## NetBird (`driver: netbird`)

Uses `github.com/netbirdio/netbird/client/embed` in userspace netstack mode:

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

- **Inbound blocking:** in `dialer` mode, initializes `embed.New` with `BlockInbound: true`,
  `BlockLANAccess: true`, and `DisableClientRoutes: true`, dropping incoming peer traffic
  regardless of remote NetBird ACLs.
- **State persistence:** leaves `StatePath` and `ConfigPath` unset for ephemeral cells (in-memory
  state) and writes them under `--state-dir` for persistent cells.
- **Prefixes:** fixed to `100.64.0.0/10` (NetBird CGNAT range).
- **Deregistration:** `Caps.Deregister` is `false`; the embedded client exposes no immediate peer
  logout RPC, so ephemeral cells rely on NetBird's control plane cleaning up offline ephemeral
  setup-key peers automatically after `Close()`.
- **Dependency note:** `github.com/netbirdio/netbird` transitively imports `cunicu.li/go-rosenpass`
  and requires the `github.com/cloudflare/circl` replace directive in `go.mod`. Keep all NetBird
  imports isolated under `internal/driver/netbird`.
