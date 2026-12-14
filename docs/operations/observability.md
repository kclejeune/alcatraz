# Observability

Alcatraz exposes three independent telemetry surfaces: structured JSON audit logs, a dedicated
Prometheus `/metrics` listener, and optional OpenTelemetry OTLP tracing. Secrets, tokens, JWTs,
and header values are never emitted to any of them.

```mermaid
flowchart TD
    Cell["Cell Runtime"] -->|"stdout (NDJSON)"| Audit["Audit Log Collector"]
    Cell -->|"stderr"| Ops["Operational Logs"]
    Cell -->|"metrics.port (CIDR-gated)"| Prom["Prometheus Scraper"]
    Cell -->|"OTLP gRPC/HTTP"| OTel["OpenTelemetry Collector"]
    Cell -. "traceparent stripped" .-> Up["Untrusted Overlay Upstream"]
```

## JSON audit log

Completed L4 connections and L7 requests reaching a route handler produce newline-delimited
JSON events on stdout. Early responses within that handler use `middleware` as the close
reason. Rejections before dispatch may have no route attribution. Admin mutations include
an action, actor when available, result and process-local generation. The UI retains the last
100 events. Output is synchronous and slow consumers can delay request completion. Failed
writes increment `auditFailures` in UI status. Operational logs go to stderr.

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

- `proxy` is populated only when `sources.proxyProtocol` parsed a PROXY v2 header; `source` always
  holds the verified client IP.
- `identity` records the authenticated caller (JWT `sub`, mTLS SAN, or `trustedHeader` user).
- `traceId` and `spanId` are included when OpenTelemetry tracing is enabled.

## Prometheus metrics

Prometheus metrics are served on their own dedicated listener (`spec.metrics`), separate from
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

### Exported metrics

| Metric | Type | Labels | Description |
| --- | --- | --- | --- |
| `alcatraz_route_upstream_reachable` | Gauge | `cell`, `route` | Latest probe result. The series disappears when the probe is removed. |
| `alcatraz_route_connections_total` | Counter | `cell`, `route`, `protocol`, `status` | Total connections or requests handled per route. |
| `alcatraz_route_bytes_total` | Counter | `cell`, `route`, `direction` | Total bytes transferred (`in` / `out`). |
| `alcatraz_driver_up` | Gauge | `cell`, `driver` | `1` when the overlay driver is up, `0` otherwise. |
| `alcatraz_driver_peers` | Gauge | `cell`, `driver` | Current number of overlay peers visible to the cell. |
| `alcatraz_driver_last_handshake_timestamp_seconds` | Gauge | `cell`, `driver` | Unix timestamp of the most recent overlay handshake (`0` if unavailable). |
| `alcatraz_driver_key_expiry_timestamp_seconds` | Gauge | `cell`, `driver` | Unix timestamp of overlay node key expiry (`0` if non-expiring). |

Counters accumulate per route name for the process lifetime, including a reused name.

## OpenTelemetry tracing

Configure `spec.telemetry.otlp` to export spans for handled connections and requests to an OTLP
collector:

```yaml
spec:
  telemetry:
    otlp:
      endpoint: 192.168.50.20:4317
      protocol: grpc        # grpc | http
      insecure: false       # true for plaintext collector inside DMZ
    sampleRate: 1.0         # 0.0 to 1.0 (parent-based trace ID ratio)
    propagateToUpstream: false
```

### Redaction

- **Collector placement:** point `otlp.endpoint` at a collector inside the DMZ or over an explicit
  egress path. Never open a DMZ-to-LAN rule just for telemetry.
- **No upstream trace leakage by default:** `propagateToUpstream` defaults to `false`, and the L7
  proxy strips incoming `Traceparent` and `Tracestate` headers so internal trace IDs are not
  exposed to untrusted overlay services.
- **No PII or secrets in spans:** spans record cell name, route name, protocol, status, and byte
  counts, never auth tokens, headers, or query strings.
