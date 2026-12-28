# Observability

Alcatraz exposes three independent telemetry surfaces: structured JSON audit logs on `stdout`, a
dedicated Prometheus `/metrics` listener, and optional OpenTelemetry OTLP tracing. Secrets,
tokens, JWTs, and header values are never emitted to any of them.

```mermaid
flowchart TD
    Cell["Cell Runtime"] -->|"stdout (NDJSON)"| Audit["Audit Log Collector"]
    Cell -->|"stderr"| Ops["Operational Logs"]
    Cell -->|"metrics.port (CIDR-gated)"| Prom["Prometheus Scraper"]
    Cell -->|"OTLP gRPC/HTTP"| OTel["OpenTelemetry Collector"]
    Cell -. "traceparent stripped" .-> Up["Untrusted Overlay Upstream"]
```

_Each telemetry sink is isolated from the untrusted overlay: audit and operational logs stay on
local stdio, `/metrics` binds its own CIDR-allowlisted port, and OTLP trace headers are stripped
before upstream dialing by default._

## JSON audit log

Every completed L4 connection and L7 request reaching a route handler emits one newline-delimited
JSON event to `stdout`. Operational logs write to `stderr`.

Example audit event:

```json
{
  "timestamp": "2026-12-09T17:00:00Z",
  "cell": "partner-ts",
  "route": "photos",
  "source": "192.168.10.42",
  "proxy": "192.168.50.2",
  "upstream": "photos.tail1234.ts.net:443",
  "bytesIn": 412,
  "bytesOut": 18432,
  "durationMs": 37,
  "closeReason": "ok",
  "identity": "laptop.lan",
  "method": "GET",
  "path": "/api/albums",
  "status": 200,
  "traceId": "4bf92f3577b34da6a3ce929d0e0e4736",
  "spanId": "00f067aa0ba902b7"
}
```

| Field               | Populated when                 | Value                                                                           |
| ------------------- | ------------------------------ | ------------------------------------------------------------------------------- |
| `source`            | Always                         | Verified client IP (from PROXY v2 if enabled, otherwise the TCP/UDP peer).      |
| `proxy`             | `sources.proxyProtocol` active | Transport TCP peer IP that sent the PROXY v2 header.                            |
| `identity`          | Inbound auth verified          | Authenticated caller (JWT `sub`, mTLS SAN, OIDC user, or `trustedHeader` user). |
| `traceId`, `spanId` | OpenTelemetry enabled          | Active trace and span identifiers for correlation.                              |

Operational notes for audit consumers:

- **Early rejections:** responses terminated inside route middleware record `closeReason:
  "middleware"`; rejections before route dispatch may have no route attribution.
- **Admin mutations:** UI and reload mutations record an `action`, `actor` (when available),
  `result`, and process-local `generation`. The embedded Admin UI retains the last 100 events.
- **Synchronous output:** audit writes are synchronous, so a stalled `stdout` collector can delay
  request completion. Failed writes increment `auditFailures` in UI status.

## Prometheus metrics

Prometheus `/metrics` runs on its own dedicated listener (`spec.metrics`), separate from
`spec.health`, because metrics expose route names and peer counts. Leaving `spec.metrics` unset
disables the listener.

```yaml
spec:
  metrics:
    address: 192.168.50.10 # optional; inherits spec.listen.address
    port: 9090
    sources:
      cidrs: [192.168.10.5/32]
```

| Metric                                             | Type    | Labels                                | Description                                                                                                 |
| -------------------------------------------------- | ------- | ------------------------------------- | ----------------------------------------------------------------------------------------------------------- |
| `alcatraz_route_upstream_reachable`                | Gauge   | `cell`, `route`                       | Latest upstream probe result (`1` reachable, `0` unreachable); series disappears when the probe is removed. |
| `alcatraz_route_connections_total`                 | Counter | `cell`, `route`, `protocol`, `status` | Total connections or requests handled per route.                                                            |
| `alcatraz_route_bytes_total`                       | Counter | `cell`, `route`, `direction`          | Total bytes transferred (`in` or `out`).                                                                    |
| `alcatraz_driver_up`                               | Gauge   | `cell`, `driver`                      | `1` when the overlay driver is up, `0` otherwise.                                                           |
| `alcatraz_driver_peers`                            | Gauge   | `cell`, `driver`                      | Current number of overlay peers visible to the cell.                                                        |
| `alcatraz_driver_last_handshake_timestamp_seconds` | Gauge   | `cell`, `driver`                      | Unix timestamp of the most recent overlay handshake (`0` if unavailable).                                   |
| `alcatraz_driver_key_expiry_timestamp_seconds`     | Gauge   | `cell`, `driver`                      | Unix timestamp of overlay node key expiry (`0` if non-expiring).                                            |

Counters accumulate per route name for the process lifetime, including if a route name is removed
and reused.

## OpenTelemetry tracing

Configure `spec.telemetry.otlp` to export spans for handled connections and requests to an OTLP
collector:

```yaml
spec:
  telemetry:
    otlp:
      endpoint: 192.168.50.20:4317
      protocol: grpc # grpc | http
      insecure: false # true for plaintext collector inside DMZ
    sampleRate: 1.0 # 0.0 to 1.0 (parent-based trace ID ratio)
    propagateToUpstream: false
```

- **Collector placement:** point `otlp.endpoint` at a collector inside the DMZ or over an explicit
  egress path. Never open a DMZ-to-LAN rule for telemetry.
- **No upstream trace leakage by default:** `propagateToUpstream` defaults to `false`, and the L7
  proxy strips incoming W3C distributed-tracing headers (`Traceparent` and `Tracestate`) so
  internal trace IDs do not reach untrusted overlay services.
- **No PII or secrets in spans:** spans record cell name, route name, protocol, status, and byte
  counts, never auth tokens, headers, or query strings.
