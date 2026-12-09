# Alcatraz Threat Model (M1 Design Review)

This document is the M1 design-level threat model review for Alcatraz. A final pass will be
performed at the M4 release gate after L7 auth, Kubernetes, Compose, NixOS, and NetBird
integration are complete.

## Trust boundaries & assets

| Zone | Trust level | Key assets |
| --- | --- | --- |
| Trusted network (LAN / main VPC) | Trusted | Internal hosts, services, forward-auth proxies (e.g. Authelia), client identities |
| DMZ segment (VLAN / DMZ VPC / K8s namespace) | Semi-trusted / isolated | `cell` processes, overlay credentials, TLS keys, persistent node state |
| Third-party overlay (Tailscale / Headscale / WireGuard / NetBird) | **Untrusted** | Remote services accessed through declared routes; remote control planes & peers |

## Threat scenarios & mitigations

### 1. Malicious overlay peer attempts to reach the trusted network or cell host
- **Vectors:** Direct TCP/UDP connections to the cell's overlay IP, PeerAPI / MagicDNS / SSH exposure, advertised subnet routes or exit nodes.
- **Controls:**
  - Userspace netstack only — no TUN device, no kernel routes, no `CAP_NET_ADMIN`.
  - Drivers never open overlay listeners.
  - `tailscale`: `ShieldsUp=true`, `RouteAll=false`, exit nodes disabled via `EditPrefs`; verified by inbound TCP port scan in conformance suite.
  - `wireguard`: `wireguard-go` + `netstack` with no `ListenTCP` calls; default routes (`0.0.0.0/0`, `::/0`) rejected in `Validate()`.
  - `netbird` (M4): `BlockInbound: true`.
  - Off-host stateful DMZ firewall (Environment Contract property 1) blocks any cell-initiated connection toward the trusted network.

### 2. DNS rebinding / poisoned overlay DNS redirects a route to a private or metadata IP
- **Vectors:** A compromised overlay control plane or DNS server resolves `photos.tail1234.ts.net` to `169.254.169.254` or `192.168.10.1`.
- **Controls:**
  - `driver.Dialer` resolves hostnames strictly through `Driver.Resolve()` (overlay DNS / static hosts only; never host DNS) and refuses any resolved IP outside `Driver.Prefixes()` (`ErrOutsideOverlayPrefixes`).
  - Host/pod egress filters deny `169.254.0.0/16`, RFC 1918, `100.64.0.0/10`, and IPv6 equivalents (`internal/egress/deny.go`).

### 3. Cross-tunneling between two untrusted overlays
- **Vectors:** A peer on overlay A pivots through Alcatraz to reach overlay B.
- **Controls:**
  - One OS process, credential set, and network namespace/Docker network/K8s namespace per overlay.
  - `warden` (Kubernetes) carries no traffic.

### 4. Unauthorized consumer or forged proxy headers on the trusted-network side
- **Vectors:** A host outside the allowed CIDR connects to a route; a client sends forged PROXY v2 headers or forged `Remote-User` headers.
- **Controls:**
  - Source CIDR allowlist enforced immediately on `Accept()` before reading any bytes (`internal/proxy/tcp.go`).
  - `sources.proxyProtocol` requires a non-empty `trustedProxies` allowlist; PROXY headers from any other peer are rejected (enforced in M2; explicitly rejected at startup in M1 until implemented).
  - `trustedHeader` requires `from` (`mtls` with SAN allowlist or `cidrs`), strips inbound auth/identity headers before forwarding, and credential-injecting upstream modes reject `inbound.mode: none` without explicit `allowUnauthenticated: true`.

### 5. Compromised cell process or host
- **Vectors:** RCE in a cell binary or host compromise attempts to exfiltrate secrets, pivot to the trusted network, or persist past TTL.
- **Controls:**
  - **Host/pod layer:** `DynamicUser=yes`, `NoNewPrivileges`, `CapabilityBoundingSet=`, `ProtectSystem=strict`, `alcatraz.slice` nftables egress chain (NixOS); `cap_drop: [ALL]`, `read_only: true`, per-cell network (Compose); restricted Pod Security + default-deny NetworkPolicy + per-cell namespace (Kubernetes).
  - **Off-host layer (required):** On-host controls cannot survive a host compromise, so one-way reachability and no-private-routes MUST be enforced off-host (router firewall / AWS Network Firewall / TGW) and verified with a canary probe.
  - **Kubernetes secret mounting note:** Anything that can create pods in a cell's namespace can mount that namespace's Secrets; one namespace per cell limits blast radius.

### 6. Untrusted upstream responses & resource exhaustion
- **Vectors:** Slowloris / stalled connections, oversized HTTP headers, unbounded concurrency, or active TCP streams blocking ephemeral TTL expiry.
- **Controls:**
  - Per-route `maxConns`, `dialTimeout`, `idleTimeout`, `responseHeaderTimeout`, and `maxHeaderBytes` (validated non-negative).
  - Active TCP connections are terminated immediately when `ctx` cancels on `SIGTERM` or TTL expiry (`internal/proxy/tcp.go`).

### 7. Config & UAPI injection
- **Vectors:** Crafted config values injecting newlines into WireGuard UAPI (`dev.IpcSet`) or path traversal in `SecretRef`.
- **Controls:**
  - Strict YAML/JSON unmarshaling (`yaml.UnmarshalStrict`, `DisallowUnknownFields`).
  - WireGuard endpoints validated for numeric port `1..65535` and zero whitespace/control characters; `allowed_ip` written as canonical `netip.Prefix.Masked().String()`.
  - `FileResolver` rejects `.`, `..`, `/`, `\`, whitespace, and NUL bytes in secret names and keys.

## M1 Gate Checklist

- [x] Prefix-enforcing dialer unit tests pass (`internal/driver`)
- [x] WireGuard live conformance test passes (handshake, echo, prefix refusal, inbound peer port scan)
- [x] Tailscale/Headscale live conformance test passes (`test/conformance/run-headscale.sh`)
- [x] NetBird embedded-client spike completed (GO)
- [ ] Homelab NixOS isolated-VLAN `tcp` smoke test (manual operator gate)
