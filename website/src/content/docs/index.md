---
title: Alcatraz
description: Single-direction userspace overlay proxy for Tailscale, Headscale, WireGuard, and NetBird.
---

# Alcatraz

Alcatraz gives a trusted network access to services on overlay networks it does not control
(Tailscale, Headscale, WireGuard, NetBird) without opening a tunnel into the trusted network.

Each overlay runs in its own isolated `cell` process in pure userspace — no TUN devices, no
kernel routes, no Linux capabilities, and no generic SOCKS or HTTP `CONNECT` proxy mode.

## Key capabilities

- **Userspace drivers:** `tailscale` (including Headscale), `wireguard` (`wireguard-go` + `netstack`), and `netbird` (`client/embed` with `BlockInbound`).
- **Protocols:** `tcp`, `udp`, `tls-passthrough` (ClientHello SNI validation), `http`, `https` (with optional QUIC/HTTP3 via `listen.http3: true`), and `grpc` (streaming + trailers, h2c or TLS).
- **Auth:** Inbound `none`, `token`, `trustedHeader`, `jwt`, and SAN-only `mtls`; upstream `passthrough`, `injectHeader`, and `mtls`.
- **Observability:** Per-connection JSON audit logs, dedicated Prometheus `/metrics` listener, and optional OpenTelemetry OTLP tracing.
- **Deployment targets:** NixOS flake module (`services.alcatraz`), Docker Compose, and Kubernetes (`alcatraz.kclj.io/v1alpha1` CRD + `warden` controller).
