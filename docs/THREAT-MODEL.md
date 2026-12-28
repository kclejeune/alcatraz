# Threat Model

This threat model defines Alcatraz's trust boundaries, threat scenarios, implemented security
controls, and residual risks for the default **`dialer`** role.

The optional **`overlay-listener`** role accepts connections inside one trusted Tailscale or
NetBird network where clients and upstreams share that network; operators choosing
`overlay-listener` must trust the overlay identity provider, restrict allowed callers, and
maintain the same off-host DMZ boundary. See [Networking Architecture](security/networking.md)
before selecting a role.

## Trust boundaries and assets

```mermaid
flowchart TD
    subgraph Trusted["Trusted Network (LAN / Main VPC)"]
        Consumer["Internal Consumers"]
        AuthProxy["Forward-Auth Proxy"]
    end

    FW{"Stateful DMZ Firewall"}

    subgraph DMZ["Isolated DMZ Segment"]
        CellA["Cell Process A (Overlay A)"]
        CellB["Cell Process B (Overlay B)"]
    end

    subgraph Untrusted["Untrusted Third-Party Overlays"]
        OverlayA["Overlay A (Tailscale / Headscale)"]
        OverlayB["Overlay B (WireGuard / NetBird)"]
    end

    Consumer -->|"1. Allowed outbound"| FW
    AuthProxy --> FW
    FW -->|"Declared route ports"| CellA
    FW -->|"Declared route ports"| CellB
    CellA -->|"Prefix-checked dial"| OverlayA
    CellB -->|"Prefix-checked dial"| OverlayB
    CellA -. "No cross-cell path" .- CellB
    DMZ -. "Blocked: DMZ -> Trusted" .-> FW
```

_Each zone is separated by an explicit enforcement boundary: the off-host stateful firewall blocks
DMZ-to-Trusted initiation, per-overlay process isolation prevents cross-cell pivoting, and
prefix-checked dialing constrains outbound overlay traffic._

| Zone                                                           | Trust level | Assets                                                                                    |
| -------------------------------------------------------------- | ----------- | ----------------------------------------------------------------------------------------- |
| Trusted network (LAN or main VPC)                              | Trusted     | Internal hosts, services, forward-auth proxies (for example, Authelia), client identities |
| DMZ segment (VLAN, DMZ VPC, or Kubernetes namespace)           | Isolated    | `cell` processes, overlay credentials, TLS keys, persistent node state                    |
| Third-party overlay (Tailscale, Headscale, WireGuard, NetBird) | Untrusted   | Remote services reached through declared routes; remote control planes and peers          |

## Out of scope

- **Compromised trusted consumers:** Alcatraz does not defend against a compromised trusted-network
  consumer that holds valid credentials for a route.
- **Upstream response content:** Alcatraz does not inspect or sanitize application-layer payloads
  returned by an untrusted upstream beyond header-size and timeout limits.
- **Off-host direction control:** the environment's router or cloud firewall owns DMZ-to-Trusted
  blocking, not the `cell` binary.

## Threat scenarios and controls

### 1. Malicious overlay peer reaches the trusted network or cell host

- **Vectors:** inbound TCP or UDP connections to the cell's overlay address, Tailscale PeerAPI
  or SSH exposure, advertised subnet routes, or exit nodes.
- **Controls:**
  - Every overlay runs in a userspace netstack without a TUN device, kernel routes, or
    `CAP_NET_ADMIN`.
  - Dialer cells bind no overlay listeners.
  - `tailscale` sets `ShieldsUp=true`, `RouteAll=false`, and clears exit nodes via `EditPrefs`;
    verified by an inbound TCP port scan from a peer in `test/conformance/run-headscale.sh`.
  - `wireguard` runs `wireguard-go` with `tun/netstack` without calling `ListenTCP` and rejects
    default routes (`0.0.0.0/0` and `::/0`) in `Validate()`; verified by an inbound peer port scan
    in `internal/driver/wireguard/conformance_test.go`.
  - `netbird` sets `BlockInbound: true`, `BlockLANAccess: true`, and `DisableClientRoutes: true`.
  - Off-host stateful DMZ firewall rules block any connection initiated from the DMZ toward the
    trusted network.

### 2. Poisoned overlay DNS redirects a route to a private or metadata IP

- **Vectors:** a compromised overlay control plane or DNS server resolves an upstream hostname to
  the cloud metadata IP (`169.254.169.254`) or a private LAN address such as `192.168.10.1`.
- **Controls:**
  - `driver.Dialer` resolves hostnames strictly through `Driver.Resolve()` (overlay DNS or static
    `hosts` only, never host DNS) and refuses any IP outside `Driver.Prefixes()` with
    `ErrOutsideOverlayPrefixes`.
  - Target egress filters deny `169.254.0.0/16`, RFC 1918 ranges, `100.64.0.0/10`, and IPv6
    equivalents (`internal/egress/deny.go`).

### 3. Cross-tunneling between two untrusted overlays

- **Vectors:** a peer on overlay A pivots through Alcatraz to reach overlay B.
- **Controls:**
  - Each overlay runs in its own OS process with separate credentials and identity, isolated in
    its own Docker bridge (`br-alcatraz-*`), systemd unit, or Kubernetes namespace.
  - `warden` carries no data-plane traffic.

### 4. Unauthorized consumer or forged proxy headers on the trusted side

- **Vectors:** a host outside `sources.cidrs` connects to a route, or a client sends forged PROXY
  v2 headers, forged `Remote-User` headers, or a hop-by-hop `Connection: <InjectHeader>` header to
  strip injected credentials.
- **Controls:**
  - Source CIDR allowlists run on accept (or per datagram for UDP and QUIC/HTTP3) before
    application bytes are processed.
  - When `sources.proxyProtocol` is set, peers outside `trustedProxies` are rejected synchronously
    before any PROXY v2 bytes are read; PROXY v2 parsing runs in a bounded worker pool to prevent
    accept-loop head-of-line blocking.
  - `trustedHeader` requires `from` (`mtls` with SAN allowlist or `cidrs`) and rejects missing or
    empty `userHeader`.
  - Upstream header stripping and `injectHeader` run inside `httputil.ReverseProxy.Rewrite` after
    hop-by-hop header removal, and also strip `req.Trailer` and W3C `Traceparent`/`Tracestate`
    (unless `telemetry.propagateToUpstream: true`).
  - Credential-injecting upstream modes reject `auth.inbound.mode: none` unless
    `allowUnauthenticated: true` is set.

### 5. Compromised cell process or host

- **Vectors:** code execution in `cell` or host compromise attempts to exfiltrate secrets, pivot
  into the trusted network, or outlive an ephemeral TTL.
- **Controls:**
  - **Host or pod layer:** NixOS runs `DynamicUser=yes`, empty `CapabilityBoundingSet`,
    `ProtectSystem=strict`, `IPAddressDeny`, and an `alcatraz.slice` nftables egress chain.
    Compose runs `cap_drop: [ALL]`, `read_only: true`, UID `65532`, and `alcatraz-docker` nftables
    rules. Kubernetes enforces `restricted` Pod Security, `automountServiceAccountToken: false`,
    `RuntimeDefault` seccomp, and a default-deny `NetworkPolicy`.
  - **Off-host layer (mandatory):** on-host controls fail if the host kernel is compromised, so
    one-way reachability and no-private-routes must be enforced off-host and verified with a
    canary probe.
  - **Residual risk on Kubernetes:** any principal that can create pods in a cell's namespace can
    mount that namespace's Secrets; one namespace per cell limits blast radius.

### 6. Resource exhaustion and config or UAPI injection

- **Vectors:** stalled upstreams, oversized headers, active TCP sessions delaying ephemeral TTL
  expiry, crafted WireGuard endpoints injecting directives into WireGuard's text-based UAPI
  interface, or path traversal in `SecretRef`.
- **Controls:**
  - Per-route `maxConns`, `dialTimeout`, `idleTimeout`, `responseHeaderTimeout`, and
    `maxHeaderBytes` are enforced across TCP, UDP, TLS passthrough, HTTP/HTTPS, and HTTP/3.
  - Active TCP and TLS-passthrough sessions close promptly when the runtime context cancels on
    `SIGTERM` or TTL expiry.
  - Strict YAML and JSON decoding (`yaml.UnmarshalStrict`, `DisallowUnknownFields`), DNS-1123
    validation on `metadata.name`, numeric port and whitespace rejection on WireGuard endpoints,
    canonical `netip.Prefix.Masked()` UAPI output, and path-character rejection in `FileResolver`.

## Verification status

| Check                                                                | Status   | Evidence / scope                                           |
| -------------------------------------------------------------------- | -------- | ---------------------------------------------------------- |
| Prefix-enforcing dialer unit tests                                   | Verified | `internal/driver` unit tests                               |
| WireGuard live inbound-isolation conformance                         | Verified | `internal/driver/wireguard/conformance_test.go`            |
| Tailscale/Headscale live inbound-isolation conformance               | Verified | `test/conformance/run-headscale.sh`                        |
| L7, UDP, QUIC/HTTP3, PROXY v2, auth, and secret-free telemetry tests | Verified | `go test ./...`                                            |
| Homelab NixOS isolated-VLAN canary probe and smoke test              | Open     | Pending live operator verification on a homelab NixOS host |
