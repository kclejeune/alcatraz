# Protocols and Routing

Each entry in `spec.routes` binds one local listener on the trusted-network side and forwards
connections to one declared `upstream.host:upstream.port` over the overlay driver.

## Supported protocols

| Protocol | Layer | TLS termination | Notes |
| --- | --- | --- | --- |
| `tcp` | L4 | None | Raw bidirectional byte stream; closes promptly on context cancel. |
| `udp` | L4 | None | Stateful NAT session table keyed by client `addr:port` with idle expiry and session cap. |
| `tls-passthrough` | L4.5 | None | Peeks ClientHello SNI and rejects missing or unlisted names without terminating TLS. |
| `http` | L7 | None | HTTP/1.1 reverse proxy with header stripping, auth, and audit logging. |
| `https` | L7 | Terminates inbound TLS | Supports HTTP/1.1, HTTP/2, and optional QUIC/HTTP3 (`listen.http3: true`). |
| `grpc` | L7 | Optional (`listen.tls`) | HTTP/2 (`h2c` without TLS, or TLS) preserving streaming and response trailers. |

```mermaid
flowchart LR
    In["Incoming Connection / Datagram"] --> PP{"PROXY v2 enabled?"}
    PP -->|"Yes: verify trustedProxies"| CIDR["Check sources.cidrs"]
    PP -->|"No"| CIDR
    CIDR -->|"TCP"| L4T["TCP Byte Splice"]
    CIDR -->|"UDP"| L4U["UDP NAT Session Table"]
    CIDR -->|"TLS Passthrough"| SNI["Peek ClientHello SNI"]
    CIDR -->|"HTTP / HTTPS / H3 / gRPC"| L7["TLS / ACME + Inbound Auth + ReverseProxy"]
    L4T --> Dial["driver.Dialer"]
    L4U --> Dial
    SNI --> Dial
    L7 --> Dial
```

## L4 protocols

### `tcp`

Forwards raw TCP streams between the trusted client and the overlay upstream. Enforces
`sources.cidrs`, `limits.maxConns`, `limits.dialTimeout`, and `limits.idleTimeout`. Active
sessions close when `SIGTERM` or an ephemeral TTL deadline cancels the runtime context.

### `udp`

Maintains a per-route NAT session table mapping each trusted client `ip:port` to a dedicated
overlay UDP socket:

- Validates every incoming datagram's source IP against `sources.cidrs` before creating or looking
  up a session.
- Enforces `limits.maxConns` as the maximum number of concurrent NAT sessions and expires idle
  sessions after `limits.idleTimeout` (default `60s`).
- Supports `auth.inbound.mode: none` only.

### `tls-passthrough`

Inspects the TLS `ClientHello` record on accepted connections without terminating TLS:

- `listen.sni` is required and must be non-empty.
- Connections with no SNI extension or an SNI not in `listen.sni` are rejected before dialing
  upstream.
- Because the client supplies the SNI in plaintext, `listen.sni` is routing validation, not
  authentication. The upstream service performs TLS authentication end to end.

## L7 protocols

### `http` and `https`

Uses a hardened `httputil.ReverseProxy` backed by `driver.Dialer`:

- Terminates inbound TLS on `https` routes using `listen.tls.certRef` and `listen.tls.keyRef`.
- Supports `upstream.tls.mode: reoriginate` with custom `serverName`, `caRef`, and optional
  upstream client certificates (`clientCertRef` / `clientKeyRef`).
- Strips inbound auth headers, `X-Alcatraz-*`, hop-by-hop headers, request trailers, and W3C
  `Traceparent`/`Tracestate` (unless `spec.telemetry.propagateToUpstream: true`).

### QUIC / HTTP3 (`listen.http3: true`)

Available on `https` routes:

- Binds a UDP listener on the same address and port alongside the TCP listener and advertises
  `Alt-Svc: h3=":port"; ma=86400` on TCP HTTPS responses.
- Enforces `sources.cidrs` per UDP datagram before QUIC handshake packets reach `quic-go`.
- Uses the same TLS certificate loader (reloaded on `SIGHUP` and file change) and inbound auth
  pipeline as TCP HTTPS.
- `sources.proxyProtocol` is rejected on `http3: true` routes because PROXY Protocol v2 is TCP
  only.

### `grpc`

Configures an HTTP/2 reverse proxy (TLS when `listen.tls` is present, or `h2c` cleartext HTTP/2
when omitted) that flushes streaming bodies immediately and forwards gRPC status trailers without
buffering.

## PROXY Protocol v2

When Alcatraz sits behind a TCP load balancer or NLB that does not preserve client source IPs,
configure `sources.proxyProtocol`:

```yaml
sources:
  cidrs: [192.168.10.0/24]
  proxyProtocol:
    version: v2
    trustedProxies: [192.168.50.2/32]
```

Rules:

- `trustedProxies` must be non-empty.
- A connection from a peer outside `trustedProxies` is rejected synchronously before reading any
  PROXY header bytes; it is never treated as a direct client.
- PROXY header parsing runs in a bounded worker pool with a short read deadline so a slow proxy
  cannot stall the accept loop.
- After parsing, the client address from the PROXY v2 header is used for `sources.cidrs`,
  `trustedHeader.from.cidrs`, and the audit log's `source` field. The real TCP peer is logged in
  the audit event's `proxy` field.
