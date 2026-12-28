# Alcatraz

Alcatraz gives a trusted LAN or VPC single-direction access to declared services on third-party
overlay networks (Tailscale, Headscale, WireGuard, and NetBird) without joining application hosts
to those overlays.

Each overlay runs inside an isolated `cell` process in a DMZ segment. Clients connect to an
ordinary local URL or port; the cell dials the remote service through an in-process userspace
network stack (no kernel TUN device or host route changes) and returns the response. Stateful
off-host firewall rules block the DMZ segment from initiating connections back into the trusted
network.

Start with the [Quickstart](docs/getting-started/quickstart.md) to run the local loopback demo or
your first cell, or read the [Overview](docs/getting-started/overview.md) and
[Networking Architecture](docs/security/networking.md) for detailed traffic flows.

## How it works

Each deployment separates the data plane (`cell`), optional Kubernetes orchestration (`warden`),
and the ingress path that carries client connections into the DMZ:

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

_Trusted clients initiate connections into the DMZ, where each isolated `cell` dials one overlay in
userspace; off-host firewall rules block return initiation, and `warden` reconciles Kubernetes
manifests without carrying data-plane traffic._

- **`cell`:** Go data-plane binary. One process joins one userspace overlay and serves its
  declared routes. A cell never routes between two overlays.
- **`warden`:** optional Kubernetes controller that reconciles `Cell` Custom Resource Definitions
  (`cells.alcatraz.kclj.io`) into Deployments, Services, NetworkPolicies, and persistent
  deregister Jobs. NixOS and Docker Compose run `cell` directly.
- **`ingress`:** target-provided routing (router and nftables, host ports, or LoadBalancer
  Service). Preserves real client IPs or forwards them via PROXY protocol v2 (an L4 header that
  carries the original client address) from `sources.proxyProtocol.trustedProxies`.

## Isolation model

Joining a shared or third-party overlay normally requires installing a daemon on an internal host,
creating a kernel TUN device, and trusting the remote control plane's ACLs to keep remote peers
out of your private network. Alcatraz removes the host network stack from the overlay:

- **One-way connectivity:** trusted clients open connections to a cell, and the cell dials out to
  the overlay. In the default `dialer` role, overlay peers cannot connect in, and cells cannot
  initiate connections to each other or back into the trusted network. (An optional
  `overlay-listener` role gates peer-to-peer access inside a single trusted Tailscale or NetBird
  network; see [Overview](docs/getting-started/overview.md).)
- **Userspace-only networking:** every overlay runs inside the `cell` Go process via an in-process
  userspace netstack. Host routing tables stay untouched, without TUN devices or Linux
  capabilities.
- **Declared upstreams only:** Alcatraz has no SOCKS5 or HTTP `CONNECT` proxy mode. A cell dials
  only the host and port declared on a route and rejects resolved IPs outside the overlay's
  declared prefixes.
- **One cell per overlay:** each overlay gets its own OS process, credentials, and identity so
  compromising or misconfiguring one overlay cannot cross-tunnel into another.
- **Explicit authentication:** every route declares `auth.inbound.mode` alongside source CIDR
  allowlists, and credential-injecting routes reject unauthenticated inbound modes unless
  `allowUnauthenticated: true` is set.
- **Bounded lifecycle:** persistent cells stop locally on shutdown (`Close()`) while keeping their
  overlay registration; ephemeral cells log out of the overlay control plane (`Deregister()`) on
  shutdown or TTL expiry.

## Off-host firewall requirements

On-host controls fail if the cell host kernel is compromised. Every production deployment must
enforce these rules off-host:

1. **One-way reachability:** stateful off-host rules let the trusted network open connections to
   cells and block cells from initiating connections back to the trusted network.
2. **No private routes:** the cell segment has no route to private address space beyond return
   traffic for established connections.
3. **Outbound internet:** allowed for overlay control planes and relays, filtered by domain or
   endpoint where the firewall supports it.
4. **Client address preservation:** real client IPs reach the cell, or an L4 ingress supplies
   PROXY protocol v2 headers from `sources.proxyProtocol.trustedProxies`.

## Configuration

All deployment targets share the `alcatraz.kclj.io/v1alpha1` `Cell` schema, published as both a
Kubernetes CRD and a standalone JSON Schema ([schema/cell.v1alpha1.json](schema/cell.v1alpha1.json)).
The manifest below joins a Tailscale network for 8 hours, accepts SSH traffic only from
`192.168.10.20` on port `2222`, and dials `100.101.12.4:22` inside the tailnet:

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

## Capabilities

- **Drivers:** `tailscale` (including Headscale via `controlURL`), `wireguard` (`wireguard-go` and
  `tun/netstack`), and `netbird` (embedded netstack client with `BlockInbound`).
- **Protocols:** `tcp`, `udp`, `tls-passthrough` (ClientHello SNI validation), `http`, `https`
  (with optional QUIC/HTTP3 via `listen.http3: true` and `certmagic` ACME TLS), and `grpc`
  (streaming and trailers, cleartext `h2c` or TLS).
- **Inbound auth:** `none` (CIDR only), `token`, `trustedHeader` (for example, Authelia), `jwt`
  (URL or static JWKS), `basic`, `password`, `mtls` (matched on Subject Alternative Names), `oidc`
  (`coreos/go-oidc` + PKCE), and `overlayIdentity`.
- **Upstream auth:** `passthrough` (with header scrubbing), `injectHeader`, and `mtls`.
- **Observability and UI:** per-connection JSON audit logs on stdout, dedicated Prometheus
  `/metrics` listener, optional OpenTelemetry OTLP tracing (`spec.telemetry.otlp`), and an opt-in
  embedded Admin UI with topology graph and permission-bounded live route toggles.
- **Deployment targets:** NixOS flake module (`nix/module.nix`), Docker Compose
  (`deploy/compose/`), and Kubernetes CRD, Helm chart, kustomize, and `warden`
  (`deploy/kubernetes/`).

## Fit and boundaries

- **Good fit:** separate organizations operate the networks and you need per-service identity
  policy, audit logs, or a bounded session TTL without joining internal hosts to the remote
  overlay.
- **Simpler alternatives:** direct overlay membership is simpler when you administer the overlay
  and want broad peer access, and a userspace port forward is enough for a single static WireGuard
  service.
- **Dedicated edge proxy:** place Caddy, Traefik, nginx, or Kubernetes Gateway API in front of
  Alcatraz for DNS-01 wildcard certificates, complex rewrites, WAF rules, caching, or load
  balancing.

## Prior art

| Project                                                                               | Covers                                                       | Differs from Alcatraz                                  |
| ------------------------------------------------------------------------------------- | ------------------------------------------------------------ | ------------------------------------------------------ |
| [wireproxy](https://github.com/whyvl/wireproxy)                                       | Userspace WireGuard tunnels plus SOCKS5/HTTP proxy           | WireGuard only; exposes generic proxy mode; no L7 auth |
| [onetun](https://github.com/aramperes/onetun)                                         | Rootless userspace WireGuard port forwarding                 | Port forwards only; no auth or lifecycle controls      |
| [caddy-tailscale](https://github.com/tailscale/caddy-tailscale)                       | Caddy transport dialing tailnet upstreams                    | Tailscale only; experimental; coupled to Caddy         |
| [tsnsrv](https://github.com/boinkor-net/tsnsrv) / tsbridge                            | Publishes a local service onto a tailnet                     | Opposite direction; composable as an ingress node      |
| [Pangolin](https://github.com/fosrl/pangolin) + [Newt](https://github.com/fosrl/newt) | Self-hosted tunneled reverse proxy with dashboard            | Own control plane; publishes your services outward     |
| [NetBird reverse proxy](https://docs.netbird.io/manage/reverse-proxy)                 | Publishes services on a NetBird network with login and certs | NetBird only                                           |

## Development

Requires Go 1.27+ (or `mise` / Nix flakes).

```sh
dagger check                        # full CI suite (tests, lint, UI, website, Docker, Trivy)
mise run check                      # lint (golangci-lint), test, and build alcatraz
go test -count=1 ./...              # unit tests and live WireGuard conformance
./test/conformance/run-headscale.sh # live Headscale conformance suite (requires Docker)
```

The unified `alcatraz` binary provides `alcatraz cell`, `alcatraz warden`, and `alcatraz version`
(standalone `cell` and `warden` binaries are also built by the Nix flake).

## Documentation and license

- [docs/README.md](docs/README.md): full documentation index (also published at `https://alcatraz.kclj.io`).
- [docs/getting-started/quickstart.md](docs/getting-started/quickstart.md): build, validate, and run a local cell.
- [docs/reference/schema.md](docs/reference/schema.md): `Cell` CRD and schema reference (`alcatraz.kclj.io/v1alpha1`).
- [docs/THREAT-MODEL.md](docs/THREAT-MODEL.md): trust boundaries, threat scenarios, and controls.
- Deployment guides: [NixOS](docs/deploy/homelab-nixos.md), [Docker Compose](docs/deploy/compose.md), [Kubernetes](docs/deploy/kubernetes.md), and [AWS Transit Gateway](docs/deploy/aws-tgw.md).
- [ROADMAP.md](ROADMAP.md): milestone status, exit gates, and post-MVP plan.

Alcatraz is licensed under the [Apache License 2.0](LICENSE).
