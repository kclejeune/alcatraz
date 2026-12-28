# Protocols and Routing

Each entry in `spec.routes` binds a local listener on the trusted-network side and forwards
connections to one declared `upstream.host:upstream.port` through the overlay driver.

## Protocol matrix

| Protocol          | Layer        | Inbound TLS termination | Behavior                                                                                                        |
| ----------------- | ------------ | ----------------------- | --------------------------------------------------------------------------------------------------------------- |
| `tcp`             | L4           | None                    | Raw bidirectional byte stream; closes promptly on context cancellation.                                         |
| `udp`             | L4           | None                    | Stateful NAT session table keyed by client `addr:port` with idle expiry and session cap.                        |
| `tls-passthrough` | L4 (TLS SNI) | None                    | Peeks `ClientHello` Server Name Indication (SNI) and rejects missing or unlisted names without terminating TLS. |
| `http`            | L7           | None                    | HTTP/1.1 reverse proxy with header stripping, inbound auth, and audit logging.                                  |
| `https`           | L7           | Terminates inbound TLS  | HTTP/1.1, HTTP/2, and optional QUIC/HTTP3 (`listen.http3: true`).                                               |
| `grpc`            | L7           | Optional (`listen.tls`) | HTTP/2 (cleartext `h2c` without TLS, or TLS) preserving streaming bodies and response trailers.                 |

Every accepted connection or datagram passes through PROXY v2 verification (if enabled) and source
CIDR filtering before protocol handling begins:

```mermaid
flowchart TD
    In["Incoming Connection / Datagram"] --> PP{"PROXY v2 enabled?"}
    PP -->|"Yes: verify trustedProxies"| CIDR["Check sources.cidrs"]
    PP -->|"No"| CIDR
    CIDR -->|"TCP"| L4T["TCP Byte Splice"]
    CIDR -->|"UDP"| L4U["UDP NAT Session Table"]
    CIDR -->|"TLS Passthrough"| SNI["Peek ClientHello SNI"]
    CIDR -->|"HTTP / HTTPS / H3 / gRPC"| L7["TLS / ACME + Auth + ReverseProxy"]
    L4T --> Dial["driver.Dialer"]
    L4U --> Dial
    SNI --> Dial
    L7 --> Dial
```

_Source CIDR and PROXY v2 checks gate every protocol path before application bytes are read or an
upstream dial is attempted._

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
- Caps concurrent NAT sessions with `limits.maxConns` and expires idle sessions after
  `limits.idleTimeout` (default `60s`).
- Supports `auth.inbound.mode: none` only.

### `tls-passthrough`

Inspects the TLS `ClientHello` record on accepted connections without terminating TLS:

- Requires a non-empty `listen.sni` list.
- Rejects connections with no SNI extension or an unlisted SNI before dialing upstream.
- Treats `listen.sni` as routing validation, not authentication, because the client sends SNI in
  plaintext. The upstream service performs TLS authentication end to end.

## L7 protocols

### `http` and `https`

Runs a hardened `httputil.ReverseProxy` backed by `driver.Dialer`:

- Terminates inbound TLS on `https` routes using `listen.tls.certRef` and `listen.tls.keyRef`.
- Supports `upstream.tls.mode: reoriginate` with custom `serverName`, `caRef`, and optional
  upstream client certificates (`clientCertRef` and `clientKeyRef`).
- Strips inbound auth headers, `X-Alcatraz-*`, hop-by-hop headers, request trailers, and W3C
  `Traceparent`/`Tracestate` (unless `spec.telemetry.propagateToUpstream: true`).

### QUIC and HTTP/3 (`listen.http3: true`)

Available on `https` routes:

- Binds a UDP listener on the same address and port alongside the TCP listener and advertises
  `Alt-Svc: h3=":port"; ma=86400` on TCP HTTPS responses.
- Enforces `sources.cidrs` per UDP datagram before QUIC handshake packets reach `quic-go`.
- Shares the TLS certificate loader (reloaded on `SIGHUP` and file change) and inbound auth
  pipeline with TCP HTTPS.
- Rejects `sources.proxyProtocol` because PROXY Protocol v2 is TCP only.

### `grpc`

Runs an HTTP/2 reverse proxy (TLS when `listen.tls` is set, or `h2c` cleartext HTTP/2 when
omitted) that flushes streaming bodies immediately and forwards gRPC status trailers without
buffering.

## PROXY Protocol v2

PROXY Protocol v2 lets a TCP load balancer prepend the original client IP to each forwarded
connection. Configure `sources.proxyProtocol` when a load balancer or NLB sits in front of
Alcatraz and does not preserve client source IPs:

```yaml
sources:
  cidrs: [192.168.10.0/24]
  proxyProtocol:
    version: v2
    trustedProxies: [192.168.50.2/32]
```

- Only PROXY Protocol `v2` (binary) is accepted; `v1` (text) headers are rejected.
- `trustedProxies` must be non-empty.
- Peers outside `trustedProxies` are rejected synchronously before any PROXY header bytes are
  read; they are never treated as direct clients.
- PROXY header parsing runs in a bounded worker pool with a short read deadline so a slow proxy
  cannot stall the accept loop.
- The parsed client IP is evaluated against `sources.cidrs` and recorded in the audit log's
  `source` field, while the transport TCP peer is logged in the `proxy` field.

See [Authentication](authentication.md) for per-protocol auth modes and
[Networking Architecture](../security/networking.md) for shared-port host/path and SNI routing
rules.
