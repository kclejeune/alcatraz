---
title: Configuration Reference
description: Unified alcatraz.kclj.io/v1alpha1 Cell schema for file configs, NixOS, Compose, and Kubernetes.
---

# Configuration Reference

All deployment targets share one schema: `alcatraz.kclj.io/v1alpha1` (`kind: Cell`).
A JSON Schema is published in `schema/cell.v1alpha1.json`.

```yaml
apiVersion: alcatraz.kclj.io/v1alpha1
kind: Cell
metadata:
  name: friend-ts
spec:
  listen: { address: 192.168.50.10 }
  health: { port: 8081, sources: { cidrs: [192.168.10.1/32] } }
  metrics: { port: 9090, sources: { cidrs: [192.168.10.5/32] } }
  telemetry:
    otlp: { endpoint: 192.168.50.20:4317, protocol: grpc }
    sampleRate: 1.0
    propagateToUpstream: false
  overlay:
    driver: tailscale
    credentialsRef: { name: friend-ts-authkey, key: authkey }
    tailscale: { hostname: homelab-proxy }
  lifecycle: { mode: ephemeral, ttl: 8h }
  sources: { cidrs: [192.168.10.0/24] }
  routes:
    - name: photos
      listen:
        port: 8443
        protocol: https
        http3: true
        tls:
          certRef: { name: photos-cert, key: tls.crt }
          keyRef: { name: photos-cert, key: tls.key }
      upstream:
        host: photos.tail1234.ts.net
        port: 443
        tls: { mode: reoriginate, serverName: photos.tail1234.ts.net }
      auth:
        inbound:
          mode: mtls
          mtls: { caRef: { name: lan-ca }, allowedSANs: { dns: [laptop.lan] } }
    - name: dns
      listen: { port: 5353, protocol: udp }
      upstream: { host: 100.101.12.4, port: 53 }
      auth: { inbound: { mode: none } }
```
