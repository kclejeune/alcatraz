# Networking Architecture

Alcatraz controls both the network boundary around each `cell` and the packet path inside it. A
cell operates in one of two explicit roles (`spec.role`): **`dialer`** (default, outbound into an
untrusted overlay) or **`overlay-listener`** (accepting verified peer connections from an overlay).

## Traffic flows

### Bridge mode (`spec.role: dialer`, default)

Trusted clients initiate connections into the DMZ; the cell dials only declared overlay upstreams
through its userspace netstack.

```mermaid
flowchart TD
    C["Trusted Client"] -->|"optional Path A edge"| EP["Reverse Proxy (Caddy / Traefik / nginx)"]
    EP -->|"mTLS or PROXY v2"| FW["Off-Host Stateful DMZ Firewall"]
    FW -->|"source CIDRs + trustedProxies"| RL["Per-IP Rate Limit & maxConns"]
    RL --> AUTH["Inbound Auth (OIDC / Password / JWT / mTLS / Token / Header)"]
    AUTH --> MUX["Route Dispatch (HostPathMux / SNIMux / L4)"]
    MUX -->|"strip creds & session cookies"| DIAL["Prefix-Checked Overlay Dialer"]
    DIAL -->|"userspace netstack only"| UP["Untrusted Overlay Upstream"]
    UP -. "inbound blocked" .-> DIAL
    DIAL -. "DMZ -> LAN blocked" .-> FW
```

### Overlay-listener mode (`spec.role: overlay-listener`)

Supported on Tailscale and NetBird. The cell binds inside the overlay netstack, verifies peer
identity via `WhoIs` at accept time, and forwards to a declared target on the same overlay. The listener role does not join a second network or publish a LAN destination.

```mermaid
flowchart TD
    PEER["Overlay Peer (Tailscale / NetBird)"] -->|"overlay TCP"| OVL["Userspace Overlay Listener"]
    OVL -->|"bounded worker pool"| WHO["Driver.WhoIs (user / node / tags)"]
    WHO -->|"per-route OverlayIdentityAuthorizer"| AUTH["Route Auth & Source Policy"]
    AUTH -->|"optional X-Alcatraz-User / Groups"| TGT["Target on the same overlay"]
```

- UDP and QUIC/HTTP3 are rejected on `overlay-listener` cells so traffic can never bind a host UDP
  socket outside the overlay.
- `WhoIs` identity metadata is attached per connection without overriding sibling routes that use
  JWT, token, mTLS, or `trustedHeader` auth on a shared port.

## Shared-port multiplexing and TLS

Multiple `http`, `https`, or `tls-passthrough` routes can share a `(listen.address, listen.port)`
tuple. Alcatraz enforces route-level isolation after dispatch rather than letting the first route
govern the whole port:

```mermaid
flowchart TD
    CONN["Accepted Connection (union CIDRs, verified PROXY v2)"] --> SPLIT{"Protocol"}
    SPLIT -->|"tls-passthrough"| SNI["SNIMux (PQ multi-record ClientHello, up to 64 KiB)"]
    SPLIT -->|"http / https"| TLS["Per-SNI tls.Config (GetConfigForClient)"]
    TLS --> HPM["HostPathMux (canonical Host + longest path prefix)"]
    SNI --> GUARD["Per-Route CIDR + OverlayIdentity + Disabled Deny"]
    HPM --> GUARD
```

- **Path safety:** `HostPathMux` and path-scoped routes reject encoded separators (`%2f`, `%5c`),
  backslashes, repeated slashes (`//`), dot-segments (`.` / `..`), and semicolon path parameters
  (`;`) before dispatch or `stripPathPrefix`.
- **Disabled-route safety:** Disabling a route on a shared port keeps its `(host, path)` or `sni`
  registered as an explicit deny handler (`503` for HTTP, immediate close for SNI) so requests
  never fall through to a broader catch-all sibling.
- **Per-route TLS & mTLS:** Shared HTTPS selects certificate, `minVersion`, and `ClientCAs` per
  SNI via `GetConfigForClient`, and every mTLS route independently re-verifies `PeerCertificates`
  against its own CA pool.
- **Zero-downtime updates:** Toggling or adding a route on one port reconciles only that
  `(bindAddr, port, protocol)` group; unrelated listeners stay connected.

## Overlay driver isolation

| Driver | Userspace netstack | Inbound blocking (`dialer`) | Dialer egress guard | Post-quantum / extras |
| --- | --- | --- | --- | --- |
| **Tailscale / Headscale** | `tsnet` + gVisor netstack | `ShieldsUp: true`, `RouteAll: false`, no exit node | Calls `NetstackDialTCP`/`UDP` directly (fails closed, never falls back to host sockets) | `OverlayListener` (`Listen` + `WhoIs`) |
| **WireGuard** | `wireguard-go` `netstack.CreateNetTUN` | No overlay listeners bound | Dials strictly inside `allowedIPs` prefixes | Per-peer `presharedKeyRef` (rejects blank/all-zero PSKs) |
| **NetBird** | `client/embed` userspace netstack | `BlockInbound: true` | Dials strictly inside NetBird overlay prefixes | `OverlayListener` (`ListenTCP` + `IdentityForIP`) |

Every driver resolves hostnames strictly through `Driver.Resolve` (or static `hosts` maps) and
verifies every resolved IP against `Driver.Prefixes()` before dialing the numeric address, closing
DNS rebinding and host-resolver fallback paths.

## Host and DMZ network boundaries

| Target | Ingress boundary | Egress boundary |
| --- | --- | --- |
| **Kubernetes** | `NetworkPolicy` allows only declared route, health, metrics, and UI ports from `sources.cidrs`. Admin UI uses a separate internal Service (`alcatraz-<cell>-ui`) independent from `spec.exposure`. | `NetworkPolicy` allows DNS (`UDP/TCP 53`) only to `kube-system` and public internet `0.0.0.0/0` / `::/0` minus RFC 1918, CGNAT, loopback, and metadata ranges. Warden enables `--require-egress-filter` and bounded container/emptyDir limits by default. |
| **Docker Compose** | Published ports bind strictly to the host DMZ IP (never `0.0.0.0`). | Use `deploy/compose/up.sh` to atomically install and verify `deploy/compose/docker-user.nft` (`br-alcatraz-*` `forward` + `input` chains) before starting Compose. |
| **NixOS** | `openFirewall` rules scope declared proxy routes and Admin UI to their bind addresses and source CIDRs. Health and metrics remain closed at the host firewall unless `openObservabilityFirewall` is enabled. | `systemd` `IPAddressDeny` + `alcatraz.slice` `nftables` egress chain + `--require-egress-filter` + `MemoryMax`/`TasksMax` caps. |
| **Edge Proxy (Path A)** | Caddy, Traefik, nginx, or Gateway API terminates public TLS / WAF / DNS-01 and forwards via mTLS (`trustedHeader`) or L4 PROXY Protocol v2 (`trustedProxies`). `trustedHeader.from.cidrs` verifies the transport proxy peer IP even under PROXY v2; common client-controlled identity and forwarding headers (`Remote-User`, `X-Forwarded-*`, `X-Real-IP`, `Forwarded`) are stripped before forwarding upstream. | See [Reverse Proxies](../deploy/reverse-proxies.md) for full configs. |

## Operator verification checklist (before internet exposure)

Static controls in `cell` and `warden` cannot replace live environment validation. Before exposing
any cell or Fleet listener to untrusted networks, operators must verify:

1. **Off-host DMZ firewall & egress canaries:** Run `deploy/scripts/verify-egress-canary.sh` with
   real private RFC1918, IPv6 ULA/link-local, cloud metadata, and unauthorized DNS targets from the
   deployed cell network namespace (or pass `--egress-canary` to `cell --require-egress-filter`).
   Verify the off-host stateful DMZ firewall independently blocks DMZ-to-LAN initiation.
2. **Kubernetes CNI & Service NAT behavior:** Confirm the active CNI enforces egress
   `NetworkPolicy` (both IPv4 and IPv6) and preserves expected source IPs (`externalTrafficPolicy:
   Local` or PROXY v2) in your cluster. Isolate high-risk cells on dedicated worker nodes.
3. **Overlay peer isolation across restart:** Run the live driver conformance suites
   (`test/conformance/run-headscale.sh`, `test/conformance/run-netbird.sh`, WireGuard) and verify
   peer port scans remain blocked immediately across persistent restarts.
4. **Artifact provenance and image digests:** Verify cosign signatures on release container digests,
   pin `warden` and `--image` to immutable `@sha256:` digests, and pass `--require-image-digest` to
   `warden run`.
5. **External security testing:** Perform an independent penetration test against the deployed
   topology (including reverse-proxy header handling, slow-request limits, and OIDC/MFA flows).

See [System Architecture](architecture.md) for internal `cell` and `warden` design and the
[Threat Model](../THREAT-MODEL.md) for residual risks.
