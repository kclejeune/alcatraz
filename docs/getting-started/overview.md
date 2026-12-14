# Overview

Use a partner's private API without joining your application servers to the partner's network.
Run Alcatraz in an isolated segment, give one cell an identity on the partner's overlay, and
publish just the API on a local port. Clients use an ordinary URL. The cell initiates the
outbound connection and returns the response. You provide stateful off-host network rules
that prevent new connections back into your LAN or VPC.

[Try the local demo or run your first cell](quickstart.md).
Start with the default **dialer** role. The optional **overlay-listener** role accepts clients
on a trusted Tailscale or NetBird overlay and reaches declared targets on that same overlay.
[Compare the two traffic flows](../security/networking.md). A cell never routes between overlays.

## Isolation model

Each overlay runs in its own isolated `cell` process inside a DMZ segment, configured by a
declarative `Cell` manifest (`alcatraz.kclj.io/v1alpha1`, also published as the
`cells.alcatraz.kclj.io` Kubernetes Custom Resource Definition):

- **Userspace netstack only:** overlay traffic stays inside the `cell` process. The host kernel
  routing table stays untouched, no TUN device is created, and no Linux capabilities
  (`CAP_NET_ADMIN`) are required.
- **Zero overlay listeners by default:** bridge cells never bind or accept inbound connections on
  the overlay interface. Every overlay driver is configured with hard inbound blocking unless
  `spec.role: overlay-listener` is explicitly set.
- **Explicit per-route forwarding:** every reachable service is declared as a route with a fixed
  listen port, protocol, source CIDR allowlist, inbound auth mode, and single upstream target.
  There is no generic SOCKS or HTTP `CONNECT` proxy mode.
- **Prefix-checked dialing:** upstream hostnames resolve strictly through the overlay's own DNS
  (or static `hosts` map) and must resolve to an IP inside the driver's declared overlay prefixes.
- **Off-host DMZ boundary:** cells run in a dedicated VLAN, DMZ VPC, or isolated namespace behind
  a stateful firewall that allows only the trusted network to initiate connections into the cell.

## Capabilities

- **Userspace drivers:** `tailscale` (including Headscale), `wireguard` (`wireguard-go` and
  `netstack`), and `netbird` (`client/embed` with `BlockInbound`).
- **Protocols:** `tcp`, `udp`, `tls-passthrough` (ClientHello SNI validation), `http`, `https`
  (with optional QUIC/HTTP3 via `listen.http3: true` and `certmagic` ACME TLS), and `grpc`
  (streaming and trailers, h2c or TLS).
- **Authentication:** inbound `none`, `token`, `trustedHeader`, `jwt`, `basic`, `password`, SAN-only `mtls`, `oidc`
  (`coreos/go-oidc` + PKCE), and `overlayIdentity`; upstream `passthrough`, `injectHeader`, and
  `mtls`.
- **Observability and UI:** per-connection JSON audit logs on stdout, a dedicated Prometheus
  `/metrics` listener, optional OpenTelemetry OTLP tracing (`spec.telemetry.otlp`), and an opt-in
  embedded Admin UI gated by a declarative `spec.ui.mode` ceiling.
- **Deployment targets:** NixOS flake module (`services.alcatraz`), Docker Compose, and
  Kubernetes (`alcatraz.kclj.io/v1alpha1` CRD and `warden` controller).

## Non-goals

- **General-purpose egress proxy:** Alcatraz does not implement SOCKS5, HTTP `CONNECT`, or
  wildcard destination forwarding.
- **Unrestricted inbound publishing:** bridge cells never expose services on your trusted network
  to peers on an untrusted overlay.
- **Replacing off-host firewalls:** on-host hardening limits blast radius, but a compromised host
  kernel can bypass on-host rules. Off-host stateful firewall enforcement is mandatory.
