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
- [x] **Public exposure / reverse-proxy mode:** shared-port `listen.hosts` / `listen.sni` virtual hosting (`HostMux` / `SNIMux`), automated ACME TLS (`listen.tls.acme`), and OIDC Authorization Code + PKCE browser login (`auth.inbound.mode: oidc`).
- [x] **Opt-in Admin UI:** embedded single-binary dashboard (`spec.ui`) with declarative mode ceilings (`off`, `toggle`, `routes`, `networks`, `admin`), CSRF guard, and separate `ui-state.json` persistence.
- [ ] **Kernel-class drivers:** OpenVPN and strongSwan/IPsec behind `isolation: kata | node-pool`.
- [ ] **SOCKS / OpenZiti drivers & Envoy sidecar:** `openconnect` with `ocproxy`/`tunsocks`, OpenZiti SDK, and `ext_authz`.
- [ ] **High availability:** multiple replicas per cell, each holding a distinct overlay identity.

## Open questions

- [ ] Container image and Helm chart registry for `v0.1.0`: GHCR or Docker Hub?
