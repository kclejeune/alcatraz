# Roadmap

Alcatraz ships its first release (`v0.1.0`) after four sequential milestones, each ending with an
explicit exit gate. Nothing is released before the final gate, and isolation checks (inbound
refused, undeclared upstream refused, no cell-to-cell path) are release-blocking on every target.

## Task graph

```text
M1: Dial path
 ├─ M1.1 Repo scaffold (Go module, flake, mise, golangci-lint)
 ├─ M1.2 Cell schema (api/v1alpha1) & strict validation
 ├─ M1.3 Driver interface (Close / Deregister), registry, prefix-checked dialer, StateStore, SecretResolver
 ├─ M1.4 Drivers: tailscale (tsnet / Headscale) & wireguard (wireguard-go + netstack)
 ├─ M1.5 cell binary: TCP routes, CIDR allowlist, TTL deadline persistence, SIGTERM handling, deregister subcommand
 ├─ M1.6 Compose conformance harness (Headscale, wg peer, echo servers) & shared driver conformance suite
 ├─ M1.7 NetBird embedded-client spike (go/no-go decision)
 └─ Gate M1: conformance green (tailscale + wireguard), design threat model reviewed, homelab TCP smoke test
       │
       ▼
M2: L7 routes and auth  (parallel: NetBird conformance work)
 ├─ M2.1 PROXY protocol v2 parser with trustedProxies enforcement
 ├─ M2.2 tls-passthrough route with ClientHello SNI validation
 ├─ M2.3 http, https (TLS cert/key reload on SIGHUP & fsnotify), and grpc (h2c/TLS, streaming, trailers)
 ├─ M2.4 Inbound auth: token, trustedHeader (from.mtls / from.cidrs), jwt (URL/static JWKS), mtls (SANs / anyFromCA)
 ├─ M2.5 Upstream auth: passthrough (header stripping), injectHeader, mtls
 ├─ M2.6 Per-route limits, JSON audit log (stdout), separate /metrics listener (Prometheus)
 └─ Gate M2: all protocols and auth modes green in harness; audit log verified secret-free
       │
       ▼
M3: Deployment targets  (parallel: NetBird conformance work)
 ├─ M3.1 Kubernetes: Cell CRD (alcatraz.kclj.io/v1alpha1), ValidatingAdmissionPolicy, warden controller
 │       (Deployment, Service, default-deny NetworkPolicy, TTL, finalizer + deregister Job), Helm & kustomize
 ├─ M3.2 Docker Compose: example stack + DOCKER-USER nftables egress rules + --require-egress-filter
 ├─ M3.3 NixOS: flake module (hardened DynamicUser systemd units, LoadCredential, alcatraz.slice nftables,
 │       openFirewall) + alcatraz up / renew / deregister CLI helpers
 └─ Gate M3: kind (Calico), Compose, and nixosTest suites green, including isolation checks
       │
       ▼
M4: NetBird and hardening
 ├─ M4.1 Integrate netbird driver (netstack + Block Inbound Connections); conformance green on all three targets
 ├─ M4.2 Final threat model review, systemd-analyze & Pod Security baselines
 ├─ M4.3 Homelab VLAN and AWS Transit Gateway deployment documentation
 ├─ M4.4 First real deployment: homelab NixOS host on isolated VLAN serving a tailnet
 └─ Gate v0.1.0: three drivers conformant on K8s, Compose, and NixOS; all isolation checks green
```

---

## Milestones

### M1 · Dial path (complete)

**Goal:** End-to-end userspace overlay dialing for `tailscale` (including Headscale) and
`wireguard`, serving `tcp` routes with source CIDR enforcement, TTL deadlines, and clean
`Close()`/`Deregister()` lifecycle semantics.

- [x] **M1.1** Repo scaffold: `go.mod`, `mise.toml`, `.golangci.yml`, `flake.nix`, `.gitignore`.
- [x] **M1.2** `api/v1alpha1` types (`alcatraz.kclj.io/v1alpha1`) and binary-enforced validation:
  - `listen.address` (cell default + route/health/metrics override), separate `metrics` listener
  - `sources.proxyProtocol` object with required non-empty `trustedProxies`
  - Single-value secret refs (`<name>` or `<name>.<key>` on file targets), separate `certRef`/`keyRef`
  - `tls-passthrough` required `listen.sni`; inbound `mtls` SAN matching (`dns`, `uri`, `anyFromCA`)
  - Unique route names and listen ports, non-empty effective source CIDRs, explicit `auth.inbound.mode`, default 24h TTL for ephemeral cells
- [x] **M1.3** `Driver` interface (`Close` and `Deregister` split), driver registry, prefix-checked dialer, `StateStore` (memory + file), and `SecretResolver` (file / systemd credentials / Compose secrets).
- [x] **M1.4** `tailscale` driver (`tsnet`, `ShieldsUp`, `RouteAll=false`, no exit node, `LocalClient.Logout`) and `wireguard` driver (`wireguard-go` + `tun/netstack`, rejecting `0.0.0.0/0` & `::/0` in `allowedIPs`, static `hosts` validated against `allowedIPs`, required `addresses`).
- [x] **M1.5** `cell` binary: config loader, `tcp` L4 byte-splice listener, on-accept CIDR check, `health` listener, TTL deadline file persistence + `--expires-at` + exit 0 at expiry, `SIGTERM` handling (ephemeral: `Deregister` + `Close`; persistent: `Close` only), and `deregister` / `renew` subcommands.
- [x] **M1.6** Hermetic Compose conformance harness (Headscale, `wg` peer, TCP echo servers) + shared driver conformance test suite (declared upstream dial, inbound TCP port scan finds nothing open, undeclared/out-of-prefix dial rejected, `Deregister()` removes peer, `SIGTERM` on persistent cell preserves identity).
- [x] **M1.7** NetBird embedded-client spike (go/no-go decision: **GO** — see `docs/spikes/netbird-embed.md`).

**M1 exit gate:** Conformance suite green for `tailscale` and `wireguard`; design-level threat model reviewed; homelab Tailscale `tcp` smoke test confirms real client IP preservation and off-host direction control.

---

### M2 · L7 routes and auth

**Goal:** Full L7 protocol support, PROXY v2, all inbound and upstream auth modes, structured audit logging, and Prometheus metrics.

- [x] **M2.1** PROXY protocol v2 parsing on accept, rejecting headers from any peer outside `sources.proxyProtocol.trustedProxies`, logging real peer as `proxy`.
- [x] **M2.2** `tls-passthrough` listener reading ClientHello SNI and rejecting missing/unlisted names without terminating TLS.
- [x] **M2.3** `http`, `https` (TLS termination + re-origination with `caRef`/`serverName`/`hostHeader`, cert reload on SIGHUP and file watch), and `grpc` (HTTP/2 with trailers, h2c or TLS with ALPN).
- [x] **M2.4** Inbound auth: `token` (named, constant-time, TLS-only), `trustedHeader` (`from.mtls` / `from.cidrs`), `jwt` (URL or static secret JWKS), and `mtls` (SAN `dns`/`uri` allowlist or `anyFromCA`). Strip inbound auth headers before forwarding.
- [x] **M2.5** Upstream auth: `passthrough` (hop-by-hop + `X-Alcatraz-*` + `stripHeaders`), `injectHeader`, and `mtls`.
- [x] **M2.6** Per-route limits (dial timeout, idle timeout, response header timeout, max header size, connection cap), per-connection JSON audit log on stdout, and dedicated `/metrics` listener.
- [x] **M2.7** Begin NetBird conformance harness work in parallel (contingent on M1.7 go decision).

**M2 exit gate:** Every protocol and auth mode passes in the conformance harness (including forged identity header tests); audit log verified to never contain secrets or header values.

---

### M3 · Deployment targets

**Goal:** Ship hardened packaging and automated isolation tests for Kubernetes, Docker Compose, and NixOS.

- [x] **M3.1** Kubernetes: `Cell` CRD (`alcatraz.kclj.io/v1alpha1`), `ValidatingAdmissionPolicy`, `warden` manifest renderer/controller plan (1-replica `Recreate` Deployment, Service from `exposure`, default-deny NetworkPolicy, no-automount ServiceAccount, projected secrets, `deregister` Job), Helm chart + kustomize manifests, unit tests.
- [x] **M3.2** Docker Compose: example stack (per-cell `br-alcatraz-*` network, `read_only: true`, `cap_drop: [ALL]`, uid 65532), `DOCKER-USER` nftables egress snippet, `--require-egress-filter` metadata probe, `Dockerfile`.
- [x] **M3.3** NixOS module (`services.alcatraz` in `flake.nix`): `DynamicUser=yes` hardened units, `LoadCredential`/`LoadCredentialEncrypted`, `StateDirectory=alcatraz/<name>`, `alcatraz.slice` nftables egress chain + `IPAddressDeny`, `openFirewall` via `networking.firewall.extraInputRules` scoped to `listen.address` and `sources.cidrs`, `cell up` transient unit helper.

**M3 exit gate:** `kind`, Compose, and `nixosTest` suites green, including all release-blocking isolation checks.

---

### M4 · NetBird and hardening

**Goal:** Integrate the `netbird` driver, complete final security review and documentation, and validate on a real homelab NixOS VLAN.

- [x] **M4.1** Integrate `netbird` driver (`github.com/netbirdio/netbird/client/embed` with `BlockInbound: true`, `BlockLANAccess: true`, `DisableClientRoutes: true`).
- [x] **M4.2** Threat model review (`docs/THREAT-MODEL.md`) and multi-pass security reviews across M1–M4.
- [x] **M4.3** Homelab VLAN (`docs/deploy/homelab-nixos.md`) and AWS Transit Gateway (`docs/deploy/aws-tgw.md`) deployment guides.
- [ ] **M4.4** First real deployment: homelab NixOS host on an isolated VLAN serving a tailnet.
- [ ] **M4.5** Finalize container/chart registry choice (GHCR vs. Docker Hub) and cut `v0.1.0`.

**v0.1.0 release gate:** Three drivers (`tailscale`, `wireguard`, `netbird`) conformant on Kubernetes, Docker Compose, and NixOS; all isolation checks green and release-blocking on every target.

---

## Testing matrix

| Layer | Coverage | Harness |
| --- | --- | --- |
| Unit | Schema validation, CIDR matching, PROXY v2 parsing, header stripping, TTL deadline persistence | `go test` |
| Driver conformance | Declared upstream dial, full TCP port scan finds nothing open, undeclared/out-of-prefix dial rejected, `Deregister()` removes peer, persistent `SIGTERM` keeps identity | Headscale, `wg` peer, self-hosted NetBird stack + echo servers |
| Route protocols | `tcp`, `tls-passthrough`, `http`, `https`, `grpc` (streaming + trailers), all inbound/upstream auth modes, forged identity headers | Same harness |
| Kubernetes | `warden` reconcile, finalizer deregister Job, TTL expiry, NetworkPolicy blocks cell-to-cell and metadata | `kind` with Calico, `envtest` |
| Compose | Shipped example serves routes; `DOCKER-USER` blocks private ranges | Compose in CI |
| NixOS | Module eval, `systemd-analyze security` threshold, IP filtering, TTL exit-0 stays stopped | `nixosTest` VMs with Headscale |

---

## Deferred post-MVP

- **Kernel-class drivers** (OpenVPN, strongSwan/IPsec) behind `isolation: kata | node-pool`.
- **SOCKS driver** for `openconnect` + `ocproxy`/`tunsocks`.
- **OpenZiti driver.**
- **Envoy sidecar** for `ext_authz`.
- **High availability:** multiple replicas per cell, each a distinct overlay node.
- **Public exposure:** public listeners, ACME certificate provisioning, built-in login, and custom-domain SNI routing.
- **Overlay listener cell:** separate cell role joining a trusted overlay with `overlayIdentity` inbound auth (including on `tcp` routes).
- **Admin UI:** opt-in via declarative `ui.mode` (`off` < `toggle` < `routes` < `networks` < `admin`), preserving declarative config as authoritative and logging every UI change with the acting user.

## Open questions

- [ ] Container image and Helm chart registry for `v0.1.0`: GHCR or Docker Hub? (Deferred until M3/M4 release prep.)
