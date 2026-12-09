---
title: Security and Threat Model
description: Security invariants, prefix enforcement, and persistent vs. ephemeral lifecycle semantics.
---

# Security and Threat Model

- **Prefix-checked dialing:** Every resolved upstream IP must fall inside `Driver.Prefixes()`.
  Overlay DNS never falls back to the host resolver.
- **On-accept enforcement:** Source CIDR allowlists and PROXY v2 `trustedProxies` checks run
  before application bytes are read.
- **Credential hygiene:** Inbound tokens, JWTs, `X-Alcatraz-*`, and `traceparent`/`tracestate`
  headers are stripped before forwarding upstream (and never logged to stdout or metrics).
- **Lifecycle separation:** Ephemeral cells call `Deregister()` then `Close()` on `SIGTERM` or
  TTL expiry. Persistent cells call `Close()` only on `SIGTERM` so restarts preserve identity;
  explicit teardown uses `cell deregister`.
