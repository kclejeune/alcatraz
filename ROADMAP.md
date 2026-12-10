# Roadmap

Alcatraz targets its initial release (`v0.1.0`) after four sequential milestones, each ending
with an exit gate. Isolation checks (inbound overlay traffic refused, undeclared upstreams
refused, no cell-to-cell path) are release-blocking on every deployment target.

## Milestone dependency graph

```mermaid
flowchart TD
  m1["M1: Dial path (complete)<br/>cell binary, v1alpha1 schema, tailscale & wireguard, TCP, TTL, conformance"]
  m2["M2: L7 routes, UDP/H3, auth & observability (complete)<br/>PROXY v2, SNI, HTTP/HTTPS/H3/gRPC/UDP, auth, audit log, metrics, OTel"]
  m3["M3: Deployment targets (complete)<br/>Kubernetes CRD & warden, Compose, NixOS module, CI, JSON Schema"]
  m4["M4: NetBird, hardening & release (in progress)<br/>netbird driver, docs, homelab VLAN smoke test, v0.1.0 tag"]
  post["Post-MVP (deferred)<br/>overlay listener cell, HA, opt-in Admin UI, kernel/SOCKS/OpenZiti drivers"]

  m1 --> m2 --> m3 --> m4 --> post
```

## Milestones

### M1: Dial path (complete)

End-to-end userspace overlay dialing for `tailscale` (including Headscale) and `wireguard`,
serving `tcp` routes with source CIDR enforcement, TTL deadlines, and separate `Close()` and
`Deregister()` lifecycle methods.

- [x] **M1.1:** repository scaffold (`go.mod`, `mise.toml`, `.golangci.yml`, `flake.nix`, `.gitignore`).
- [x] **M1.2:** `api/v1alpha1` types (`alcatraz.kclj.io/v1alpha1`) and binary-enforced validation (`listen.address`, separate `metrics` listener, `sources.proxyProtocol.trustedProxies`, single-value `certRef`/`keyRef`, required `listen.sni` on `tls-passthrough`, SAN-only `mtls`, unique ports and route names, explicit `auth.inbound.mode`, 24h ephemeral TTL default).
- [x] **M1.3:** `Driver` interface (`Close` and `Deregister` split), driver registry, prefix-checked dialer, `StateStore` (`MemoryStore` and `FileStore`), and `SecretResolver`.
- [x] **M1.4:** `tailscale` driver (`tsnet`, `ShieldsUp`, `RouteAll=false`, no exit node, `LocalClient.Logout`) and `wireguard` driver (`wireguard-go` and `tun/netstack`, rejecting `0.0.0.0/0` and `::/0` in `allowedIPs`, static `hosts` validated against `allowedIPs`).
- [x] **M1.5:** `cell` binary (`run`, `validate`, `deregister`, `renew`, `version`), `tcp` L4 byte-splice listener, on-accept CIDR check, `health` listener, persisted TTL deadline, and `SIGTERM` handling.
- [x] **M1.6:** hermetic conformance harness (`test/conformance/run-headscale.sh` and live in-process WireGuard peer) covering declared upstream dialing, inbound TCP port scans, out-of-prefix refusal, `Deregister()`, and persistent identity preservation across `Close()`.
- [x] **M1.7:** NetBird embedded-client spike ([docs/spikes/netbird-embed.md](docs/spikes/netbird-embed.md), decision: go).

### M2: L7 routes, UDP/HTTP3, auth, and observability (complete)

L7 protocol support, UDP and QUIC/HTTP3 forwarding, PROXY v2, all inbound and upstream auth
modes, structured audit logging, Prometheus metrics, and OpenTelemetry tracing.

- [x] **M2.1:** async PROXY protocol v2 parsing on accept, rejecting peers outside `sources.proxyProtocol.trustedProxies` and logging the L4 peer as `proxy`.
- [x] **M2.2:** `tls-passthrough` listener reading ClientHello SNI and rejecting missing, duplicate, or unlisted names without terminating TLS.
- [x] **M2.3:** `http`, `https` (TLS termination, re-origination with `caRef`/`serverName`/`hostHeader`, SIGHUP and file-poll cert reload, optional QUIC/HTTP3 via `listen.http3: true`), `grpc` (HTTP/2 with trailers, h2c or TLS), and `udp` session-tracked forwarding.
- [x] **M2.4:** inbound auth (`token`, `trustedHeader`, `jwt` with URL or static JWKS, and SAN-only `mtls`), stripping inbound auth headers before forwarding upstream.
- [x] **M2.5:** upstream auth (`passthrough`, `injectHeader`, and `mtls`), stripping hop-by-hop, `X-Alcatraz-*`, and configured headers on both headers and trailers.
- [x] **M2.6:** per-route limits, per-connection JSON audit log on stdout, dedicated `/metrics` listener, and optional OpenTelemetry OTLP tracing (`spec.telemetry.otlp`) with `traceId`/`spanId` log correlation.

### M3: Deployment targets (complete)

Hardened packaging and configuration for Kubernetes, Docker Compose, and NixOS.

- [x] **M3.1:** Kubernetes `Cell` CRD (`alcatraz.kclj.io/v1alpha1`), `ValidatingAdmissionPolicy`, `warden` controller (`warden run` and `warden render`, Server-Side Apply, status updates, finalizer waiting on persistent `deregister` Job), kustomize manifests with least-privilege RBAC, and per-cell Helm chart.
- [x] **M3.2:** Docker Compose stack (`br-alcatraz-*` networks, `read_only: true`, `cap_drop: [ALL]`, UID 65532), `DOCKER-USER` nftables snippet, `--require-egress-filter` metadata probe, and `Dockerfile`.
- [x] **M3.3:** NixOS module (`nix/module.nix` exported in `flake.nix`) with hardened `DynamicUser` units, `LoadCredential`/`LoadCredentialEncrypted`, `alcatraz.slice` nftables egress chain, `networking.firewall.extraInputRules`, `cell up` transient unit helper, `nix/tests.nix` (`nixosTest`), GitHub Actions CI, and `schema/cell.v1alpha1.json`.

### M4: NetBird, hardening, and release (in progress)

- [x] **M4.1:** `netbird` driver (`github.com/netbirdio/netbird/client/embed` with `BlockInbound`, `BlockLANAccess`, `DisableClientRoutes`, and persistent `StatePath`/`ConfigPath`) plus conformance test hook.
- [x] **M4.2:** threat model review ([docs/THREAT-MODEL.md](docs/THREAT-MODEL.md)) and multi-pass security reviews across M1 through M4.
- [x] **M4.3:** Homelab VLAN ([docs/deploy/homelab-nixos.md](docs/deploy/homelab-nixos.md)), AWS Transit Gateway ([docs/deploy/aws-tgw.md](docs/deploy/aws-tgw.md)), and Cloudflare Nimbus docs site (`website/`).
- [ ] **M4.4:** first real deployment on a homelab NixOS host on an isolated VLAN serving a tailnet.
- [ ] **M4.5:** lock `vendorHash` in `flake.nix`, choose container/chart registry (GHCR or Docker Hub), and tag `v0.1.0`.

## Testing matrix

| Layer | Coverage | Harness |
| --- | --- | --- |
| Unit | Schema validation, CIDR matching, PROXY v2 parsing, header stripping, TTL persistence, OTel span/audit correlation, warden manifests | `go test -count=1 ./...` |
| Driver conformance | Declared upstream dial, inbound TCP port scan finds nothing open, out-of-prefix refusal, `Deregister()`, persistent `Close()` identity preservation | Headscale Compose script, live in-process `wireguard-go` peer, self-hosted NetBird stack |
| Route protocols | `tcp`, `udp`, `tls-passthrough`, `http`, `https`, QUIC/HTTP3, `grpc`, all inbound and upstream auth modes, forged identity headers | `internal/proxy` and `internal/auth` suites |
| Kubernetes | `warden` manifest hardening, projected secrets, NetworkPolicy egress exceptions, deregister Job | `internal/warden` tests (`envtest` and `kind`/Calico planned for CI) |
| NixOS | Module evaluation, `systemd-analyze security`, `alcatraz.slice` nftables rules, `extraInputRules` | `nix/tests.nix` (`nixosTest`) |

## Post-MVP scope (implemented & deferred)

- [x] **Overlay listener cell:** `spec.role: overlay-listener` with `driver.OverlayListener` (`tailscale` `WhoIs`) and `auth.inbound.mode: overlayIdentity` (`allowedUsers`, `allowedNodes`, `allowedTags`) on L4 and L7 routes.
- [x] **Opt-in reverse-proxy primitives:** shared-port `listen.hosts`, `listen.paths` (longest-prefix routing), and `listen.sni` (`HostMux` / `SNIMux`), automated ACME TLS (`certmagic`), OIDC PKCE login (`coreos/go-oidc`), lightweight PIN/password gate (`auth.inbound.mode: password`), verified identity header forwarding (`auth.upstream.forwardIdentity`), and bounded per-IP rate limiting (`limits.rateLimit`).
- [x] **Opt-in Admin UI & ACLs:** embedded SvelteKit dashboard (`spec.ui`) with topology graph, route inspector drawer, declarative mode ceilings (`off`, `toggle`, `routes`, `networks`, `admin`), NetBird-style user/group ACLs (`spec.ui.acls`), live route reconciliation, and separate `ui-state.json` persistence.
- [ ] **NetBird `overlay-listener` parity:** extend `driver.OverlayListener` and `overlayIdentity` peer/group checks to the `netbird` driver.
- [ ] **Kernel-class drivers:** OpenVPN and strongSwan/IPsec behind `isolation: kata | node-pool`.
- [ ] **SOCKS / OpenZiti drivers & Envoy sidecar:** `openconnect` with `ocproxy`/`tunsocks`, OpenZiti SDK, and `ext_authz`.
- [ ] **High availability:** multiple replicas per cell, each holding a distinct overlay identity.

## Optional reverse-proxy expansion (NetBird Proxy benchmark)

Alcatraz keeps the default `cell` binary minimal and auditable. Reverse-proxy features are split
into two tiers so users who only need isolated overlay forwarding pay zero complexity cost:

| Capability (NetBird Proxy reference) | Tier | Status / Plan |
| --- | --- | --- |
| Automatic TLS (TLS-ALPN-01 / ACME) | Minimal `cell` (opt-in) | Implemented via `certmagic` (`listen.tls.acme`) |
| L4 TCP/UDP + SNI TLS passthrough | Minimal `cell` | Implemented (`tcp`, `udp`, `tls-passthrough`, `SNIMux`) |
| Shared-port host & path-prefix routing | Minimal `cell` (opt-in) | Implemented (`listen.hosts`, `listen.paths`, `HostMux`) |
| SSO / OIDC login + claim allowlists | Minimal `cell` (opt-in) | Implemented via `coreos/go-oidc` (`auth.inbound.mode: oidc`) |
| Lightweight PIN / password gate | Minimal `cell` (opt-in) | Implemented (`auth.inbound.mode: password`) |
| Verified identity header forwarding | Minimal `cell` (opt-in) | Implemented (`auth.upstream.forwardIdentity` -> `X-Alcatraz-User` / `X-Alcatraz-Groups`) |
| Per-IP token-bucket rate limiting | Minimal `cell` (opt-in) | Implemented (`limits.rateLimit`) |
| User/group ACLs on routes & providers | Minimal `cell` (opt-in) | Implemented (`spec.ui.acls`, intersected with `spec.ui.mode`) |
| Mesh-only private services (peer identity) | Minimal `cell` (opt-in) | Implemented on `tailscale`; planned for `netbird` driver |
| Path-prefix stripping (`stripPathPrefix`) | Minimal `cell` (opt-in) | Planned (tiny opt-in boolean alongside `listen.paths`) |
| DNS-01 ACME provider matrix | Optional heavy tier | Delegate to Caddy/Traefik in front or optional Caddy dialer plugin |
| Complex path/header/redirect rewrites | Optional heavy tier | Delegate to Caddy/Traefik/Gateway API in front |
| WAF, caching, compression, multi-backend LB | Optional heavy tier | Delegate to Caddy/Traefik/Envoy in front (via `proxyProtocol` + `trustedHeader` + `mtls`) |
| Optional Caddy transport plugin (`alcatraz.dialer`) | Optional heavy tier | Planned future module wiring Caddy's `reverse_proxy` onto `driver.Dialer` without bloating `cell` |

## Open questions

- [ ] Container image and Helm chart registry for `v0.1.0`: GHCR or Docker Hub?
