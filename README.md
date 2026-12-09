# Alcatraz

Alcatraz is a single-direction proxy that gives a trusted network access to services on overlay
networks it does not control (Tailscale, Headscale, WireGuard, NetBird) without opening a tunnel
into the trusted network. It runs in an isolated DMZ segment, joins each overlay in userspace,
and dials only the upstreams explicitly declared in configuration.

> [!WARNING]
> Alcatraz is under active development and has no releases yet. The `alcatraz.kclj.io/v1alpha1`
> schema, CLI flags, and deployment manifests may change before `v0.1.0`. See
> [ROADMAP.md](ROADMAP.md) for current milestone progress.

## The problem

Joining a third-party or shared overlay network (a friend's tailnet, a partner's WireGuard mesh,
or a vendor's NetBird network) normally means installing a daemon on a host inside your LAN or
VPC, creating a TUN device, and trusting the remote control plane's ACLs not to reach back into
your private network.

Alcatraz flips that trust boundary:

- **One-way by construction.** Consumers on your trusted network open connections to a cell; the
  cell dials out to the overlay. Overlay peers can never connect in, and cells cannot reach each
  other or initiate connections back toward the trusted network.
- **Zero host-network footprint.** Every overlay runs entirely in userspace inside the `cell`
  process—no TUN devices, no kernel routes, and no Linux capabilities.
- **Declared upstreams only.** There is no generic SOCKS5 or HTTP `CONNECT` proxy mode. A cell
  refuses to dial any host or port not declared in a route, and refuses any resolved address
  outside the overlay's own prefixes.

## Philosophy

Alcatraz is built around five design principles:

1. **One cell per overlay.** Each overlay gets its own OS process, credentials, and identity.
   Compromising or misconfiguring one overlay cannot cross-tunnel into another.
2. **Defense-in-depth isolation.** Isolation is enforced in four layers—process (userspace
   netstack, no inbound listeners, prefix-checked dialer), host/pod (systemd sandboxing,
   NetworkPolicy, `cap_drop: [ALL]`), between-overlays (separate processes), and network
   (off-host stateful DMZ rules). Each layer holds even if the one outside it is misconfigured.
3. **One schema across every target.** The Go types in `api/v1alpha1` (`alcatraz.kclj.io/v1alpha1`)
   are the single source of truth for file configs, the Kubernetes CRD, JSON Schema, and the
   NixOS module.
4. **Explicit authentication and authorization.** Every route states `auth.inbound.mode`
   explicitly (`none`, `token`, `trustedHeader`, `jwt`, `mtls`) alongside in-process source CIDR
   allowlists. Credential-injecting routes reject unauthenticated inbound modes unless explicitly
   overridden.
5. **Ephemeral by default, clean on teardown.** Cells support both persistent and TTL-bounded
   ephemeral lifecycles, with separate `Close()` (preserving persistent identity on restarts) and
   `Deregister()` (removing peers on expiry or explicit teardown).

## Architecture

```text
Trusted network                DMZ segment (VLAN, VPC, or cluster)              Overlays
┌────────────────┐   one-way   ┌───────────┐      ┌──────────────────────────┐  ┌─────────────────┐
│ LAN / VPC      │────────────▶│ Ingress   │─────▶│ cell: friend-ts (tsnet)  │─▶│ Shared tailnet  │
│ clients        │             │ LB / host │      │ cell: lab-wg (wireguard) │─▶│ WireGuard peer  │
│                │             │ real IPs  │      │ cell: club-nb (netbird)  │─▶│ NetBird network │
└────────────────┘             └───────────┘      └──────────────────────────┘  └─────────────────┘
                                                             ▲
                                                    reconciles (config only)
                                                             │
                                                  ┌──────────────────────────┐
                                                  │ warden (Kubernetes only) │
                                                  └──────────────────────────┘
```

- **`cell`:** The Go data-plane binary. One process, one userspace overlay, N declared routes.
- **`warden`:** Optional Kubernetes controller (`controller-runtime`) that reconciles `Cell`
  resources into Deployments, Services, NetworkPolicies, and TTL teardown Jobs. Never carries
  traffic. NixOS and Docker Compose run `cell` directly without it.
- **`ingress`:** Whatever the target provides (router + nftables, host ports, LoadBalancer
  Service). Must preserve the real client IP or pass it via PROXY protocol v2 from a trusted
  proxy.

### Environment contract

Because on-host controls can be removed if the cell host is compromised, every deployment must
provide four properties off-host:

1. **One-way reachability:** Stateful off-host rules allow the trusted network to open
   connections to cells, and forbid cells from opening connections to the trusted network.
2. **No private routes:** The cell segment has no route to private address space beyond return
   traffic for established connections.
3. **Outbound internet:** Allowed for overlay control planes and relays (filtered by domain or
   endpoint where the environment supports it).
4. **Client address preservation:** Real client IPs reach the cell, or an L4 ingress supplies
   PROXY v2 from `sources.proxyProtocol.trustedProxies`.

## Configuration overview

```yaml
apiVersion: alcatraz.kclj.io/v1alpha1
kind: Cell
metadata:
  name: friend-ts
spec:
  enabled: true
  listen: { address: 192.168.50.10 }
  metrics: { port: 9090, sources: { cidrs: [192.168.10.5/32] } }
  health: { port: 8081, sources: { cidrs: [192.168.10.1/32] } }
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

### Supported capabilities (MVP target)

| Area | Scope |
| --- | --- |
| Drivers | `tailscale` (also Headscale via `controlURL`), `wireguard` (`wireguard-go` + `netstack`), `netbird` (embedded netstack) |
| Protocols | `tcp`, `tls-passthrough` (SNI validation), `http`, `https`, `grpc` (streaming + trailers, h2c or TLS) |
| Inbound auth | `none` (CIDR only), `token`, `trustedHeader` (e.g. Authelia), `jwt`, `mtls` (SAN allowlists) |
| Upstream auth | `passthrough`, `injectHeader`, `mtls` |
| Deployment targets | NixOS module (hardened systemd units + `alcatraz up`), Docker Compose, Kubernetes (`Cell` CRD + `warden`) |

## Prior art

| Project | Covers | Differs from Alcatraz |
| --- | --- | --- |
| [wireproxy](https://github.com/whyvl/wireproxy) | Userspace WireGuard client with declared TCP tunnels and a SOCKS5/HTTP proxy | WireGuard only; includes the generic proxy mode Alcatraz rules out; no L7 auth |
| [onetun](https://github.com/aramperes/onetun) | Userspace WireGuard port forwarding without root | Port forwards only |
| [caddy-tailscale](https://github.com/tailscale/caddy-tailscale) | Caddy transport dialing tailnet upstreams through an embedded node | Tailscale only; experimental; runs inside a general-purpose web server |
| [tsnsrv](https://github.com/boinkor-net/tsnsrv) / tsbridge | Expose a local service onto a tailnet | Opposite direction; composable as an ingress node for trusted-overlay bridging |
| [Pangolin](https://github.com/fosrl/pangolin) + [Newt](https://github.com/fosrl/newt) | Self-hosted tunneled reverse proxy with identity and dashboard | Own control plane and tunnels; publishes your services outward |
| [NetBird reverse proxy](https://docs.netbird.io/manage/reverse-proxy) | Publishes services on a NetBird network with built-in login and certs | NetBird networks only |

## Development

Requires Go 1.26+ (or `mise` / Nix flakes).

```sh
mise run check        # lint, test, and build
go test ./...         # unit tests
go build ./cmd/cell   # build the cell binary
```

## Status and license

See [ROADMAP.md](ROADMAP.md) for the milestone plan, exit gates, and post-MVP roadmap.

Alcatraz is licensed under the [Apache License 2.0](LICENSE).
