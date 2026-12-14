# Alcatraz

Use a partner's private API without joining your application servers to the partner's network.
Run Alcatraz in an isolated segment, give one cell an identity on the partner's overlay, and
publish just the API on a local port. Clients use an ordinary URL. The cell initiates the
outbound connection and returns the response. You provide stateful off-host network rules
that prevent new connections back into your LAN or VPC.

[Try the local demo or run your first cell](docs/getting-started/quickstart.md).
Start with the default **dialer** role. The optional **overlay-listener** role accepts clients
on a trusted Tailscale or NetBird overlay and reaches declared targets on that same overlay.
[Compare the two traffic flows](docs/security/networking.md). A cell never routes between overlays.

> [!WARNING]
> Alcatraz has no tagged release yet. The `alcatraz.kclj.io/v1alpha1` schema, CLI flags, and
> deployment manifests may change before `v0.1.0`. See [ROADMAP.md](ROADMAP.md) for current
> status.

## Isolation model

Joining a third-party or shared overlay network (a friend's tailnet, a partner's WireGuard mesh,
or a vendor's NetBird network) normally requires installing a daemon on a host inside your LAN or
VPC, creating a kernel TUN device, and relying on the remote control plane's ACLs to keep
remote peers out of your private network.

Alcatraz keeps the host network stack out of the overlay:

- **One-way connectivity:** consumers on your trusted network open connections to a cell, and the
  cell dials out to the overlay. In dialer mode overlay peers cannot connect in, and cells cannot initiate
  connections to each other or back toward the trusted network.
- **Userspace-only networking:** every overlay runs inside the `cell` Go process via userspace
  netstack. The host keeps its routing table unchanged and needs neither TUN devices nor Linux
  capabilities.
- **Declared upstreams only:** there is no SOCKS5 or HTTP `CONNECT` proxy mode. A cell dials
  only the host and port declared on a route, and rejects any resolved address outside the
  overlay's own prefixes.

## Design principles

- **One cell per overlay:** each overlay gets its own OS process, credentials, and identity so
  compromising or misconfiguring one overlay cannot cross-tunnel into another.
- **Defense-in-depth isolation:** isolation is enforced across four layers (process, host or pod,
  between overlays, and off-host network rules). The deployment must supply the off-host rules described below.
- **Single schema across targets:** the Go types in `api/v1alpha1` (`alcatraz.kclj.io/v1alpha1`)
  define file configs, the Kubernetes CRD, [schema/cell.v1alpha1.json](schema/cell.v1alpha1.json),
  and the NixOS module.
- **Explicit authentication:** every route declares `auth.inbound.mode` explicitly alongside
  in-process source CIDR allowlists. Credential-injecting routes reject unauthenticated inbound
  modes unless `allowUnauthenticated: true` is set.
- **Clean teardown:** cells support persistent and TTL-bounded ephemeral lifecycles. `Close()`
  stops a persistent cell without erasing its overlay identity; `Deregister()` removes peers on
  expiry or explicit teardown.

## Architecture

```mermaid
flowchart TD
  subgraph Trusted["Trusted network"]
    clients["LAN / VPC clients"]
  end

  subgraph DMZ["DMZ segment (VLAN, VPC, or cluster)"]
    ingress["Ingress (LB or host ports, real client IPs)"]
    ts["cell: friend-ts (tsnet)"]
    wg["cell: lab-wg (wireguard-go)"]
    nb["cell: club-nb (netbird embed)"]
    warden["warden (Kubernetes only, config only)"]
    ingress --> ts
    ingress --> wg
    ingress --> nb
    warden -. reconciles .-> ts
    warden -. reconciles .-> wg
    warden -. reconciles .-> nb
  end

  subgraph Overlays["Untrusted overlays"]
    o_ts["Shared tailnet / Headscale"]
    o_wg["WireGuard peer"]
    o_nb["NetBird network"]
  end

  clients -- "one-way" --> ingress
  ts --> o_ts
  wg --> o_wg
  nb --> o_nb
```

- **`cell`:** the Go data-plane binary. One process joins one userspace overlay and serves its
  declared routes.
- **`warden`:** optional Kubernetes controller that reconciles `Cell` Custom Resource Definitions
  (`cells.alcatraz.kclj.io`) into Deployments, Services, NetworkPolicies, and persistent
  deregister Jobs. It carries no application traffic. NixOS and Docker Compose run `cell` directly.
- **`ingress`:** whatever the target provides (router and nftables, host ports, or LoadBalancer
  Service). It must preserve the client IP or forward it via PROXY protocol v2 from
  `sources.proxyProtocol.trustedProxies`.

### Environment contract

On-host controls can be removed if the cell host is compromised, so every deployment must enforce
four properties off-host:

1. **One-way reachability:** stateful off-host rules let the trusted network open connections to
   cells and block cells from opening connections to the trusted network.
2. **No private routes:** the cell segment has no route to private address space beyond return
   traffic for established connections.
3. **Outbound internet:** allowed for overlay control planes and relays, filtered by domain or
   endpoint where the firewall supports it.
4. **Client address preservation:** real client IPs reach the cell, or an L4 ingress supplies
   PROXY v2 from `sources.proxyProtocol.trustedProxies`.

## Configuration

All deployment targets share the same `alcatraz.kclj.io/v1alpha1` `Cell` schema, published both as
a Kubernetes Custom Resource Definition (CRD) and as a standalone JSON Schema
([schema/cell.v1alpha1.json](schema/cell.v1alpha1.json)):

```yaml
apiVersion: alcatraz.kclj.io/v1alpha1
kind: Cell
metadata:
  name: friend-ts
spec:
  enabled: true
  listen: { address: 192.168.50.10 }
  health: { port: 8081, sources: { cidrs: [192.168.10.1/32] } }
  metrics: { port: 9090, sources: { cidrs: [192.168.10.5/32] } }
  overlay:
    driver: tailscale # tailscale | wireguard | netbird
    credentialsRef: { name: friend-ts-authkey, key: authkey }
    tailscale:
      controlURL: https://controlplane.tailscale.com
      hostname: homelab-proxy
      tags: [tag:guest-proxy]
  lifecycle:
    mode: ephemeral # persistent | ephemeral
    ttl: 8h
  sources:
    cidrs: [192.168.10.0/24]
  routes:
    - name: nas-ssh
      listen: { port: 2222, protocol: tcp }
      upstream: { host: 100.101.12.4, port: 22 }
      sources: { cidrs: [192.168.10.20/32] }
      auth: { inbound: { mode: none } }
```

### Capabilities

- **Drivers:** `tailscale` (also Headscale via `controlURL`), `wireguard` (`wireguard-go` and
  `tun/netstack`), and `netbird` (embedded netstack client with `BlockInbound`).
- **Protocols:** `tcp`, `udp`, `tls-passthrough` (ClientHello SNI validation), `http`, `https`
  (with optional QUIC/HTTP3 via `listen.http3: true` and `certmagic` ACME TLS), and `grpc`
  (streaming and trailers, h2c or TLS).
- **Inbound auth:** `none` (CIDR only), `token`, `trustedHeader` (e.g. Authelia), `jwt` (URL or
  static JWKS), `basic`, `password`, SAN-only `mtls`, `oidc` (`coreos/go-oidc` + PKCE), and `overlayIdentity`.
- **Upstream auth:** `passthrough` (header stripping), `injectHeader`, and `mtls`.
- **Observability and UI:** per-connection JSON audit logs on stdout, dedicated Prometheus
  `/metrics` listener, optional OpenTelemetry OTLP tracing (`spec.telemetry.otlp`), and an opt-in
  embedded Admin UI with topology graph and ceiling-gated route toggles.
- **Deployment targets:** NixOS flake module (`nix/module.nix`), Docker Compose
  (`deploy/compose/`), and Kubernetes CRD, Helm chart, kustomize, and `warden`
  (`deploy/kubernetes/`).

## When to use Alcatraz

Direct membership is simpler when you administer the overlay and want broad peer access.
A userspace port forward may be enough for a single WireGuard service. Choose Alcatraz when
different organizations operate the networks and you want to give specific consumers an API
or SSH port with its own identity policy, audit history, or deadline. Use a dedicated edge
proxy for wildcard certificates, complex rewrites, caching or load balancing.

## Prior art

| Project | Covers | Differs from Alcatraz |
| --- | --- | --- |
| [wireproxy](https://github.com/whyvl/wireproxy) | Userspace WireGuard client with declared TCP tunnels and a SOCKS5/HTTP proxy | WireGuard only; includes the generic proxy mode Alcatraz rules out; no L7 auth |
| [onetun](https://github.com/aramperes/onetun) | Userspace WireGuard port forwarding without root | Port forwards only |
| [caddy-tailscale](https://github.com/tailscale/caddy-tailscale) | Caddy transport dialing tailnet upstreams through an embedded node | Tailscale only; experimental; runs inside a general-purpose web server |
| [tsnsrv](https://github.com/boinkor-net/tsnsrv) / tsbridge | Expose a local service onto a tailnet | Opposite direction; composable as an ingress node for trusted-overlay bridging |
| [Pangolin](https://github.com/fosrl/pangolin) + [Newt](https://github.com/fosrl/newt) | Self-hosted tunneled reverse proxy with identity and dashboard | Own control plane and tunnels; publishes your services outward |
| [NetBird reverse proxy](https://docs.netbird.io/manage/reverse-proxy) | Publishes services on a NetBird network, with built-in login and certs | NetBird networks only |

## Development

Requires Go 1.27+ (or `mise` / Nix flakes).

```sh
mise run check                     # lint (golangci-lint), test, and build cell
go test -count=1 ./...             # unit tests and live WireGuard conformance
./test/conformance/run-headscale.sh # live Headscale conformance suite (requires Docker)
go build -o build/warden ./cmd/warden
```

## Documentation and license

- [docs/README.md](docs/README.md): full documentation index (also published at `https://alcatraz.kclj.io`).
- [docs/getting-started/quickstart.md](docs/getting-started/quickstart.md): build, validate, and run a local cell.
- [docs/reference/schema.md](docs/reference/schema.md): `Cell` CRD and schema reference (`alcatraz.kclj.io/v1alpha1`).
- [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md): trust boundaries, threat scenarios, and controls.
- [docs/deploy/homelab-nixos.md](docs/deploy/homelab-nixos.md), [docs/deploy/compose.md](docs/deploy/compose.md), [docs/deploy/kubernetes.md](docs/deploy/kubernetes.md), [docs/deploy/aws-tgw.md](docs/deploy/aws-tgw.md): deployment guides.
- [ROADMAP.md](ROADMAP.md): milestone status, exit gates, and post-MVP plan.

Alcatraz is licensed under the [Apache License 2.0](LICENSE).
