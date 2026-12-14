# Authentication

Alcatraz separates **inbound authentication** (verifying who on the trusted network is calling
the route) from **upstream authentication** (what credentials the cell sends to the service on
the untrusted overlay).

```mermaid
flowchart TD
    C["Trusted Client (mTLS / JWT / OIDC / token)"] --> In["Inbound Auth Verification"]
    In -->|"Verified identity logged to audit"| Scrub["Scrubber: strip Authorization, OIDC cookies, X-Alcatraz-*, trailers, traceparent"]
    Scrub --> Up["Upstream Auth (passthrough / injectHeader / mTLS)"]
    Up --> S["Overlay Upstream Service"]
```

## Inbound authentication modes

Configure `routes[].auth.inbound`:

| Mode | Protocols | Summary |
| --- | --- | --- |
| `none` | All | Source CIDR allowlist only. |
| `basic` | HTTPS or TLS gRPC | Browser or client Basic auth with `basic.users[].username` and `passwordRef`. |
| `password` | HTTP or HTTPS | Browser password form using `password.secretRef` and `cookieSecretRef`. Use TLS for clients. |
| `token` | HTTPS or TLS gRPC | Constant-time bearer or header token match from a `SecretRef`. |
| `trustedHeader` | `http`, `https`, `grpc` | Reads caller identity from a forward-auth proxy header (`Remote-User`, etc.). |
| `jwt` | `http`, `https`, `grpc` | Verifies JWT signatures via JWKS, `issuer`, and `audience`. |
| `mtls` | `https`, `grpc` | Verifies client TLS certificates against `caRef` and a SAN allowlist. |
| `oidc` | `http`, `https` | Browser OIDC Authorization Code + PKCE login with AES-GCM encrypted session cookie and claim allowlists. |
| `overlayIdentity` | `tcp`, `http`, `https`, `grpc` | Verifies overlay peer identity (`allowedUsers`, `allowedNodes`, `allowedTags`) on `spec.role: overlay-listener` cells. |

### `token`

Compares the configured header (default `Authorization: Bearer <token>`) against a secret using
constant-time comparison (`subtle.ConstantTimeCompare`). The matched token is stripped before
forwarding upstream.

### `trustedHeader`

Intended for deployments behind a trusted forward-auth proxy such as Authelia or Authentik.

```yaml
auth:
  inbound:
    mode: trustedHeader
    trustedHeader:
      userHeader: Remote-User
      groupsHeader: Remote-Groups
      from:
        cidrs: [192.168.10.5/32]
```

- `from` is required and must constrain the proxy peer via `cidrs`, `mtls`, or both.
- Missing or empty `userHeader` values are rejected.
- If `sources.proxyProtocol` is enabled, `from.cidrs` is checked against the verified client
  address.

### `jwt`

Validates `Authorization: Bearer <jwt>` against a remote JWKS endpoint (cached with background
refresh), verifying signature, expiration, `issuer`, and `audience`. The JWT subject is recorded in
the audit log `identity` field and the `Authorization` header is stripped before forwarding.

### `mtls`

Validates client certificates during the TLS handshake against `caRef`:

```yaml
auth:
  inbound:
    mode: mtls
    mtls:
      caRef: { name: lan-ca }
      allowedSANs:
        dns: [laptop.lan]
        uri: [spiffe://homelab.internal/ns/apps/sa/backup]
```

- Matches strictly on Subject Alternative Names (`dns` and `uri`), never the legacy Subject Common
  Name (`CN`).
- Requires at least one allowed SAN unless `anyFromCA: true` is set explicitly.
- Because the MVP does not perform CRL or OCSP revocation checks, issue short-lived client
  certificates.

## Upstream authentication modes

Configure `routes[].auth.upstream`:

- **`passthrough`** (default): forwards the request after stripping Alcatraz inbound credentials.
- **`injectHeader`**: injects a static header (for example, an upstream API key from a `SecretRef`)
  inside `httputil.ReverseProxy.Rewrite` after hop-by-hop header removal.
- **`mtls`**: presents `auth.upstream.mtls.certRef` and `auth.upstream.mtls.keyRef` when dialing
  the upstream TLS server.

### Safety guard on credential injection

If `auth.upstream.mode` injects credentials (`injectHeader` or `mtls`), Alcatraz rejects
`auth.inbound.mode: none` at validation time unless `auth.inbound.allowUnauthenticated: true` is
set explicitly.

## Credential hygiene

Before forwarding any HTTP or gRPC request to an untrusted overlay upstream, Alcatraz:

1. Strips inbound `Authorization`, configured token headers, `trustedHeader` user/group headers,
   and all `X-Alcatraz-*` headers.
2. Strips request trailers (`req.Trailer`) so hop-by-hop smuggling cannot bypass header scrubbing.
3. Strips W3C `Traceparent` and `Tracestate` headers unless `spec.telemetry.propagateToUpstream:
   true`.
4. Never writes tokens, JWTs, private keys, or header values to audit logs, operational logs,
   Prometheus metrics, or OpenTelemetry spans.
