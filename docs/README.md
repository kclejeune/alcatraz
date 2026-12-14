# Alcatraz Documentation

Alcatraz gives a trusted network single-direction access to services on untrusted overlay networks
(Tailscale, Headscale, WireGuard, and NetBird) without opening a route back into the trusted
network.

This directory is the single source of truth for both GitHub and the documentation site at
`https://alcatraz.kclj.io`.

## Getting Started

- [Overview](getting-started/overview.md): isolation model, capabilities, and non-goals.
- [Quickstart](getting-started/quickstart.md): validate and run a local `cell` process end to end.
- [CLI Reference](getting-started/cli.md): `cell` and `warden` commands, flags, and signals.

## Reference

- [Cell Schema](reference/schema.md): field-by-field reference for `alcatraz.kclj.io/v1alpha1`.
- [Overlay Drivers](reference/drivers.md): Tailscale, Headscale, WireGuard, and NetBird setup.
- [Protocols and Routing](reference/protocols.md): TCP, UDP, TLS passthrough, HTTP/HTTPS, HTTP/3, gRPC, and PROXY v2.
- [Authentication](reference/authentication.md): inbound verification, upstream credential injection, and header stripping.

## Operations

- [Lifecycle and State](operations/lifecycle.md): ephemeral vs. persistent cells, `Close` vs. `Deregister`, TTLs, and TLS reload.
- [Observability](operations/observability.md): JSON audit log schema, Prometheus `/metrics`, and OpenTelemetry OTLP tracing.
- [Admin UI](operations/admin-ui.md): opt-in embedded Admin UI with topology graph, live route toggles, and route inspector.

## Deployment

- [NixOS (Homelab VLAN)](deploy/homelab-nixos.md): flake module, `DynamicUser`, and `alcatraz.slice` nftables egress filtering.
- [Docker Compose](deploy/compose.md): hardened containers, per-cell bridges, and `alcatraz-docker` nftables rules.
- [Kubernetes](deploy/kubernetes.md): `alcatraz.kclj.io/v1alpha1` CRD, `ValidatingAdmissionPolicy`, `warden`, and Helm.
- [AWS Transit Gateway](deploy/aws-tgw.md): DMZ VPC topology with AWS Network Firewall or Network Access Analyzer.
- [Reverse Proxies](deploy/reverse-proxies.md): pairing Alcatraz cells with Caddy, Traefik, nginx, or Kubernetes Gateway API.

## Security and Design Records

- [System Architecture](security/architecture.md): `cell` and `warden` internal design and four-layer isolation model.
- [Networking Architecture](security/networking.md): `dialer` and `overlay-listener` packet flows, shared-port muxing, driver netstacks, and DMZ boundaries.
- [Threat Model](THREAT-MODEL.md): trust boundaries, attack vectors, implemented controls, and verification status.
- [NetBird Embedded Client Evaluation](spikes/netbird-embed.md): technical spike for `client/embed` integration.
