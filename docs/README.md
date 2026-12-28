# Alcatraz Documentation

Alcatraz gives a trusted network single-direction access to declared services on third-party
overlay networks (Tailscale, Headscale, WireGuard, and NetBird) without opening a route back into
the trusted network.

This directory is the canonical source for both GitHub and `https://alcatraz.kclj.io`.

- **New to Alcatraz:** start with [Overview](getting-started/overview.md), then run the
  [Quickstart](getting-started/quickstart.md).
- **Deploying to a DMZ:** pick your target under [Deployment](#deployment) and configure routes
  using the [Cell CRD and Schema](reference/schema.md).
- **Reviewing security boundaries:** read [System Architecture](security/architecture.md),
  [Networking Architecture](security/networking.md), and the [Threat Model](THREAT-MODEL.md).

## Getting Started

- [Overview](getting-started/overview.md): isolation model, cell roles, capabilities, and non-goals.
- [Quickstart](getting-started/quickstart.md): run the local loopback demo or start a userspace `cell` end to end.

## Reference

- [CLI Reference](reference/cli.md): `cell` and `warden` commands, flags, workflows, and signals.
- [Cell CRD and Schema](reference/schema.md): field-by-field reference for `alcatraz.kclj.io/v1alpha1`.
- [Overlay Drivers](reference/drivers.md): Tailscale, Headscale, WireGuard, and NetBird setup and isolation rules.
- [Protocols and Routing](reference/protocols.md): TCP, UDP, TLS passthrough, HTTP/HTTPS, HTTP/3, gRPC, and PROXY v2.
- [Authentication](reference/authentication.md): inbound verification, upstream credential injection, reusable OIDC clients, and header scrubbing.

## Deployment

- [NixOS (Homelab VLAN)](deploy/homelab-nixos.md): flake module, `DynamicUser`, and `alcatraz.slice` nftables egress filtering.
- [Docker Compose](deploy/compose.md): hardened containers, per-cell bridges, and `alcatraz-docker` nftables rules.
- [Kubernetes](deploy/kubernetes.md): `alcatraz.kclj.io/v1alpha1` CRD, `ValidatingAdmissionPolicy`, `warden`, and Helm.
- [AWS Transit Gateway](deploy/aws-tgw.md): DMZ VPC topology with AWS Network Firewall and Network Access Analyzer.
- [Reverse Proxies](deploy/reverse-proxies.md): pairing Alcatraz cells with Caddy, Traefik, nginx, or Kubernetes Gateway API.

## Operations

- [Lifecycle and State](operations/lifecycle.md): ephemeral vs. persistent cells, shutdown vs. overlay deregistration, TTLs, and reload rules.
- [Observability](operations/observability.md): JSON audit log schema, Prometheus `/metrics`, and OpenTelemetry OTLP tracing.
- [Admin UI](operations/admin-ui.md): opt-in embedded Admin UI with topology graph, live route toggles, and Fleet Dashboard.

## Architecture and Security

- [System Architecture](security/architecture.md): `cell` and `warden` internal design and four-layer isolation model.
- [Networking Architecture](security/networking.md): `dialer` and `overlay-listener` packet flows, shared-port routing, driver netstacks, and DMZ boundaries.
- [Threat Model](THREAT-MODEL.md): trust boundaries, attack vectors, implemented controls, and verification status.
- [NetBird Embedded Client](spikes/netbird-embed.md): technical evaluation for `client/embed` integration.
