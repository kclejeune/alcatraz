# Networking Architecture

Alcatraz controls both the network boundary around each `cell` and the packet path inside it. A
cell operates in one of two explicit roles (`spec.role`): **`dialer`** (default, outbound into an
untrusted overlay) or **`overlay-listener`** (accepting verified peer connections inside one
trusted overlay).

## Traffic flows

### Dialer mode (`spec.role: dialer`, default)

Trusted clients initiate connections into the DMZ; the cell dials only declared overlay upstreams
through its userspace netstack.

```mermaid
flowchart TD
    C["Trusted Client"] -->|"direct LAN / VPC"| FW["Off-Host Stateful DMZ Firewall"]
    C -->|"optional edge proxy"| EP["Reverse Proxy (Caddy / Traefik / nginx)"]
    EP -->|"mTLS or PROXY v2"| FW
    FW -->|"source CIDRs + trustedProxies"| RL["Per-IP Rate Limit & maxConns"]
    RL --> AUTH["Inbound Auth (OIDC / Password / JWT / mTLS / Token / Header)"]
    AUTH --> MUX["Route Dispatch (HostPathMux / SNIMux / L4)"]
    MUX -->|"strip creds & session cookies"| DIAL["Prefix-Checked Overlay Dialer"]
    DIAL -->|"userspace netstack only"| UP["Untrusted Overlay Upstream"]
    UP -. "inbound blocked" .-> DIAL
    DIAL -. "DMZ -> LAN blocked" .-> FW
```

_In `dialer` mode, traffic initiates strictly from the trusted network toward the overlay; the
cell rejects inbound overlay connections and the off-host firewall blocks DMZ-to-LAN initiation._

### Overlay-listener mode (`spec.role: overlay-listener`)

Supported on Tailscale and NetBird. The cell binds inside the overlay netstack, verifies peer
identity via the driver's `WhoIs` lookup at accept time, and forwards to a declared target on the
same overlay. The listener role never joins a second network or publishes a LAN destination.

Each accepted overlay connection passes through:

1. **Overlay accept:** the userspace overlay listener accepts TCP traffic from a Tailscale or
   NetBird peer.
2. **Peer lookup:** a bounded worker pool calls `Driver.WhoIs` to resolve the peer's user, node,
   and tags.
3. **Route authorization:** the route enforces `OverlayIdentityAuthorizer` alongside its source
   policy and any sibling L7 auth.
4. **Same-overlay dial:** the cell dials the declared target on the same overlay, optionally
   forwarding `X-Alcatraz-User` and group headers when `forwardIdentity` is enabled.

- UDP and QUIC/HTTP3 are rejected on `overlay-listener` cells so traffic never binds a host UDP
  socket outside the overlay.
- `WhoIs` identity metadata attaches per connection without overriding sibling routes that use
  JWT, token, mTLS, or `trustedHeader` auth on a shared port.

## Shared-port multiplexing and TLS

Multiple `http`, `https`, or `tls-passthrough` routes can share a `(listen.address, listen.port)`
tuple. Alcatraz enforces route-level isolation after dispatch rather than letting the first route
govern the port:

```mermaid
flowchart TD
    CONN["Accepted Connection (union CIDRs, verified PROXY v2)"] --> SPLIT{"Protocol"}
    SPLIT -->|"tls-passthrough"| SNI["SNIMux (PQ multi-record ClientHello, up to 64 KiB)"]
    SPLIT -->|"http / https"| TLS["Per-SNI tls.Config (GetConfigForClient)"]
    TLS --> HPM["HostPathMux (canonical Host + longest path prefix)"]
    SNI --> GUARD["Per-Route CIDR + OverlayIdentity + Disabled Deny"]
    HPM --> GUARD
```

_Shared listeners perform coarse union CIDR and PROXY v2 checks on accept, then enforce per-route
CIDR, TLS, auth, and disabled-route guards after SNI or host/path dispatch._

- **Path safety:** `HostPathMux` and path-scoped routes reject encoded separators (`%2f`, `%5c`),
  backslashes, repeated slashes (`//`), dot-segments (`.` and `..`), and semicolon path parameters
  (`;`) before dispatch or `stripPathPrefix`.
- **Disabled-route safety:** disabling a route on a shared port keeps its `(host, path)` or `sni`
  registered as an explicit deny handler (`503` for HTTP, immediate close for SNI) so requests
  never fall through to a broader catch-all sibling.
- **Per-route TLS and mTLS:** shared HTTPS selects certificate, `minVersion`, and `ClientCAs` per
  SNI via `GetConfigForClient`, and every mTLS route independently re-verifies `PeerCertificates`
  against its own CA pool.
- **Zero-downtime updates:** toggling or adding a route on one port reconciles only that
  `(bindAddr, port, protocol)` group; unrelated listeners stay connected.

## Overlay driver isolation

| Driver                    | Userspace netstack                     | Inbound blocking (`dialer`)                        | Dialer egress guard                                                                     | Additional controls                                         |
| ------------------------- | -------------------------------------- | -------------------------------------------------- | --------------------------------------------------------------------------------------- | ----------------------------------------------------------- |
| **Tailscale / Headscale** | `tsnet` + gVisor netstack              | `ShieldsUp: true`, `RouteAll: false`, no exit node | Calls `NetstackDialTCP`/`UDP` directly (fails closed; never falls back to host sockets) | `OverlayListener` (`Listen` + `WhoIs`)                      |
| **WireGuard**             | `wireguard-go` `netstack.CreateNetTUN` | No overlay listeners bound                         | Dials strictly inside `allowedIPs` prefixes                                             | Per-peer `presharedKeyRef` (rejects blank or all-zero PSKs) |
| **NetBird**               | `client/embed` userspace netstack      | `BlockInbound: true`                               | Dials strictly inside NetBird overlay prefixes                                          | `OverlayListener` (`ListenTCP` + `IdentityForIP`)           |

Every driver resolves hostnames strictly through `Driver.Resolve` (or static `hosts` maps) and
verifies every resolved IP against `Driver.Prefixes()` before dialing the numeric address, closing
DNS rebinding and host-resolver fallback paths.

## Host and DMZ network boundaries

| Target                  | Ingress boundary                                                                                                                                                                                                                                                                                                                    | Egress boundary                                                                                                                                                                                                        |
| ----------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **Kubernetes**          | `NetworkPolicy` allows only declared route, health, metrics, and UI ports from `sources.cidrs`. Admin UI runs on a separate internal Service (`alcui-<cell>`) independent of `spec.exposure`.                                                                                                                                       | `NetworkPolicy` allows DNS (`UDP/TCP 53`) only to `kube-system` and public internet minus RFC 1918, CGNAT, loopback, and metadata ranges. `warden` enables `--require-egress-filter` and bounded resource limits.      |
| **Docker Compose**      | Published ports bind strictly to the host DMZ IP (never `0.0.0.0`).                                                                                                                                                                                                                                                                 | `deploy/compose/up.sh` (requires Python 3 and `nftables` with `destroy table`) atomically installs and verifies `deploy/compose/docker-user.nft` (`br-alcatraz-*` `forward` and `input` chains) before Compose starts. |
| **NixOS**               | `openFirewall` scopes declared proxy routes and Admin UI to their bind addresses and source CIDRs. Health and metrics stay closed unless `openObservabilityFirewall` is enabled.                                                                                                                                                    | `systemd` `IPAddressDeny`, `alcatraz.slice` `nftables` egress chain, `--require-egress-filter`, and `MemoryMax`/`TasksMax` caps.                                                                                       |
| **External Edge Proxy** | Edge proxy terminates public TLS, WAF, or DNS-01 and forwards via mTLS (`trustedHeader`) or L4 PROXY v2 (`trustedProxies`). `trustedHeader.from.cidrs` checks the transport proxy peer IP even under PROXY v2; common identity/forwarding headers (`Remote-User`, `X-Forwarded-*`, `X-Real-IP`, `Forwarded`) are stripped upstream. | See [Reverse Proxy Integration](../deploy/reverse-proxies.md) for proxy configurations.                                                                                                                                |

## Pre-exposure verification checklist

Static controls in `cell` and `warden` do not replace live environment verification. Before
exposing a cell or Fleet listener to untrusted networks:

1. **Off-host DMZ firewall and egress canaries:** run `deploy/scripts/verify-egress-canary.sh`
   from the deployed cell network namespace (or pass `--egress-canary` to
   `cell --require-egress-filter`):
   - Requires Python 3, literal IP endpoints, a known-reachable TCP target via `--control IP:PORT`,
     and blocked targets for `--private-canary IP:PORT`, `--ipv6-canary [IP]:PORT`, and
     `--dns-canary IP:53` (checks TCP and UDP).
   - Confirm each canary is listening from an authorized network first; a timeout alone does not
     prove firewall enforcement.
   - Verify independently that the off-host stateful firewall blocks DMZ-to-LAN initiation, and
     apply full private-range egress rules separately for ad-hoc `cell up` units (which deny only
     link-local and metadata IPs).
2. **Runtime health probes:** configure a runtime health probe against the `Cell` health endpoint
   when deploying distroless images.
3. **Kubernetes CNI and Service NAT behavior:** confirm the active CNI enforces egress
   `NetworkPolicy` (both IPv4 and IPv6) and preserves expected client source IPs
   (`externalTrafficPolicy: Local` or PROXY v2). Isolate high-risk cells on dedicated worker
   nodes.
4. **Overlay peer isolation across restarts:** run the live driver conformance suites
   (`test/conformance/run-headscale.sh`, `test/conformance/run-netbird.sh`, WireGuard) and confirm
   peer port scans stay blocked immediately across persistent restarts.
5. **Artifact provenance and image digests:** verify cosign signatures on release container
   digests, pin `warden` and `--image` to immutable `@sha256:` digests, and pass
   `--require-image-digest` to `warden run`.
6. **External security testing:** perform an independent penetration test against the deployed
   topology (including reverse-proxy header handling, slow-request limits, and OIDC/MFA flows).

See [System Architecture](architecture.md) for internal `cell` and `warden` design and the
[Threat Model](../THREAT-MODEL.md) for residual risks.
