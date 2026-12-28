# Overview

Alcatraz lets hosts on a trusted LAN or VPC reach declared services on a third-party overlay
network without joining those hosts to the overlay. Each overlay runs inside an isolated `cell`
process in a DMZ segment; trusted clients connect to a local URL or port, the cell dials out over
an in-process userspace network stack, and stateful off-host firewall rules block the cell segment
from initiating connections back into the trusted network.

Follow the [Quickstart](quickstart.md) to run the local loopback demo or your first cell, or read
[Networking Architecture](../security/networking.md) for packet-level diagrams.

## Cell roles

Each `Cell` manifest declares one role (`spec.role`). A cell never routes between two overlays.

| Role               | Inbound clients                                                          | Outbound targets                        | Supported drivers                   |
| ------------------ | ------------------------------------------------------------------------ | --------------------------------------- | ----------------------------------- |
| `dialer` (default) | Trusted LAN or VPC clients on local listen ports                         | Declared services on the joined overlay | `tailscale`, `wireguard`, `netbird` |
| `overlay-listener` | Verified peers on a trusted overlay (via driver `WhoIs` identity lookup) | Declared targets on that same overlay   | `tailscale`, `netbird`              |

Start with `dialer` unless you specifically need to gate peer-to-peer access inside a single
trusted Tailscale or NetBird network.

## Isolation model

Each overlay runs in its own `cell` process configured by a declarative `Cell` manifest
(`alcatraz.kclj.io/v1alpha1`, also published as the `cells.alcatraz.kclj.io` Kubernetes CRD):

- **Zero host network footprint:** overlay packets stay inside the `cell` process's userspace
  netstack. Host kernel routing tables stay untouched, no TUN device is created, and
  `CAP_NET_ADMIN` is not required.
- **No overlay listeners in dialer mode:** `dialer` cells never bind or accept inbound connections
  on the overlay interface. Every driver enables hard inbound blocking unless
  `spec.role: overlay-listener` is set.
- **Explicit per-route forwarding:** every reachable service is declared as a route with a fixed
  listen port, protocol, source CIDR allowlist, inbound auth mode, and single upstream target.
  Alcatraz has no SOCKS5 or HTTP `CONNECT` proxy mode.
- **Prefix-checked dialing:** upstream hostnames resolve strictly through the overlay's own DNS
  (or static `hosts` map) and must resolve to an IP inside the driver's declared overlay prefixes.
- **Off-host DMZ boundary:** cells run in a dedicated VLAN, DMZ VPC, or isolated namespace behind
  a stateful firewall that allows only the trusted network to initiate connections into the cell.

## Capabilities

- **Userspace drivers:** `tailscale` (including Headscale), `wireguard` (`wireguard-go` and
  `netstack`), and `netbird` (`client/embed` with `BlockInbound`).
- **Protocols:** `tcp`, `udp`, `tls-passthrough` (ClientHello SNI validation), `http`, `https`
  (with optional QUIC/HTTP3 via `listen.http3: true` and `certmagic` ACME TLS), and `grpc`
  (streaming and trailers, cleartext `h2c` or TLS).
- **Authentication:** inbound `none`, `token`, `trustedHeader`, `jwt`, `basic`, `password`,
  `mtls` (matched on Subject Alternative Names), `oidc` (`coreos/go-oidc` + PKCE), and
  `overlayIdentity`; upstream `passthrough`, `injectHeader`, and `mtls`.
- **Observability and UI:** per-connection JSON audit logs on stdout, a dedicated Prometheus
  `/metrics` listener, optional OpenTelemetry OTLP tracing (`spec.telemetry.otlp`), and an opt-in
  embedded Admin UI bounded by a declarative `spec.ui.mode` permission ceiling.
- **Deployment targets:** NixOS flake module (`services.alcatraz`), Docker Compose, and
  Kubernetes (`alcatraz.kclj.io/v1alpha1` CRD and `warden` controller).

## Out of scope

- **General-purpose egress proxy:** Alcatraz does not implement SOCKS5, HTTP `CONNECT`, or
  wildcard destination forwarding.
- **Unrestricted inbound publishing:** `dialer` cells never expose services on your trusted
  network to peers on an untrusted overlay.
- **Replacing off-host firewalls:** on-host hardening limits blast radius, but a compromised host
  kernel can bypass on-host rules. Off-host stateful firewall enforcement is mandatory.

## Next steps

- **Run locally:** follow the [Quickstart](quickstart.md) to run the in-memory loopback demo or
  start a local userspace cell.
- **Configure a cell:** inspect [Cell CRD and Schema](../reference/schema.md),
  [Overlay Drivers](../reference/drivers.md), and [Authentication](../reference/authentication.md).
- **Deploy in a DMZ:** pick [NixOS](../deploy/homelab-nixos.md),
  [Docker Compose](../deploy/compose.md), [Kubernetes](../deploy/kubernetes.md), or
  [AWS Transit Gateway](../deploy/aws-tgw.md).
- **Review security boundaries:** read [System Architecture](../security/architecture.md) and the
  [Threat Model](../THREAT-MODEL.md).
