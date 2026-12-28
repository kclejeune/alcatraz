# Authentication

Alcatraz separates **inbound authentication** (verifying callers on the trusted network) from
**upstream authentication** (credentials the cell sends to the service on the overlay). Inbound
credentials are verified, recorded by identity in the audit log, and stripped before any request
leaves the cell.

```mermaid
flowchart TD
    C["Trusted Client"] --> In{"Inbound Auth Verification"}
    In -->|"Reject"| Deny["401 / 403 / Close"]
    In -->|"Verified identity"| Scrub["Credential Scrubber"]
    Deny -. "audit event" .-> Audit["Audit Log (stdout, secret-free)"]
    Scrub -. "identity" .-> Audit
    Scrub -->|"strip inbound creds, cookies, X-Alcatraz-*, trailers"| Up{"Upstream Auth"}
    Up -->|"passthrough"| S["Overlay Upstream"]
    Up -->|"injectHeader / mTLS"| S
```

_Unauthenticated requests terminate before reaching the scrubber or upstream; verified callers are
recorded in the secret-free audit log and stripped of trusted-side credentials before upstream
authentication runs._

## Inbound authentication modes

Configure `routes[].auth.inbound`:

| Mode              | Protocols                      | Mechanism                                                                                                              |
| ----------------- | ------------------------------ | ---------------------------------------------------------------------------------------------------------------------- |
| `none`            | All                            | Source CIDR allowlist only.                                                                                            |
| `basic`           | HTTPS, TLS gRPC                | HTTP Basic auth against `basic.users[].username` and `passwordRef`.                                                    |
| `password`        | HTTP, HTTPS                    | Browser password form with `password.secretRef` and `cookieSecretRef`; serve over TLS.                                 |
| `token`           | HTTPS, TLS gRPC                | Constant-time bearer or custom-header token match against a `SecretRef`.                                               |
| `trustedHeader`   | `http`, `https`, `grpc`        | Reads caller identity from a forward-auth proxy header (`Remote-User`, etc.).                                          |
| `jwt`             | `http`, `https`, `grpc`        | Verifies JWT signatures via JWKS, `issuer`, and `audience`.                                                            |
| `mtls`            | `https`, `grpc`                | Verifies client TLS certificates against `caRef` and a Subject Alternative Name (SAN) allowlist.                       |
| `oidc`            | `http`, `https`                | Browser OIDC Authorization Code + PKCE login with AES-GCM encrypted session cookie and claim allowlists.               |
| `overlayIdentity` | `tcp`, `http`, `https`, `grpc` | Verifies overlay peer identity (`allowedUsers`, `allowedNodes`, `allowedTags`) on `spec.role: overlay-listener` cells. |

See [Admin UI](../operations/admin-ui.md) for reusable `spec.oidcClients` definitions and
[Networking Architecture](../security/networking.md) for `overlay-listener` `WhoIs` authorization.

### `token`

Compares the configured header (default `Authorization: Bearer <token>`) against a secret using
constant-time comparison (`subtle.ConstantTimeCompare`), then strips the matched header before
forwarding upstream.

### `trustedHeader`

Use when Alcatraz sits behind a forward-auth proxy such as Authelia or Authentik:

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
- Even when `sources.proxyProtocol` is enabled, `from.cidrs` verifies the transport proxy peer IP.

### `jwt`

Validates `Authorization: Bearer <jwt>` against a remote JWKS endpoint (cached with background
refresh) or static JWKS, verifying signature, expiration, `issuer`, and `audience`. The JWT
subject is recorded in the audit log `identity` field, and `Authorization` is stripped before
forwarding.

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
- Alcatraz does not perform certificate revocation checks (CRL or OCSP); issue short-lived client
  certificates.

### Browser and overlay modes (`basic`, `password`, `oidc`, `overlayIdentity`)

- **`basic` and `password`:** configure `basic.users[]` (`username`, `passwordRef`) for HTTP Basic
  auth over TLS, or `password` (`secretRef`, `cookieSecretRef`) for a browser login form.
- **`oidc`:** define reusable OIDC providers under `spec.oidcClients` (see
  [Reusable OIDC clients](#reusable-oidc-clients)) and reference them via `clientRef`, or
  configure inline per route.
- **`overlayIdentity`:** requires `spec.role: overlay-listener` and authorizes peers by
  `allowedUsers`, `allowedNodes`, or `allowedTags` using driver `WhoIs` lookup. See
  [Networking Architecture](../security/networking.md).

## Reusable OIDC clients

Declare shared OIDC credentials once under `spec.oidcClients` and reference a named client with
`{ mode: oidc, oidc: { clientRef: corp } }` in `auth.inbound` or `spec.ui.auth`. Inline OIDC
configuration remains supported for declarative routes.

```yaml
spec:
  oidcClients:
    corp:
      issuer: https://idp.example.com
      clientID: apps
      clientSecretRef: { name: corp-sso, key: client }
      cookieSecretRef: { name: corp-sso, key: cookie }
      redirectURL: https://app.example.com/app/callback
      sessionTTL: 2h
      allowedGroups: [ops, engineering]
```

### Overrides and callbacks

- A declarative route can override the client's redirect URL, scopes, or TTL; setting any claim
  allowlist replaces all three inherited allowlists. Public Admin UI OIDC access requires a claim
  allowlist.
- Redirect URLs require HTTPS except on loopback and need a dedicated callback per public origin
  registered with the IdP. On shared listeners, both the callback and its `/logout` suffix must
  belong to the protected path.

### Sessions, logout, and reloads

- Routes sharing a named client and redirect URL share sessions and logout while each request
  enforces the receiving route's claim restrictions and maximum lifetime; the Admin UI keeps an
  independent session. Send `POST` to `/_alcatraz/logout` or `<callback>/logout` to revoke a
  session.
- Because browser cookies span ports on the same host, use separate hostnames for distinct trust
  boundaries.
- Route-only reloads preserve named-client sessions. Editing a named client or rotating its
  secrets requires restarting the cell, and restarting or rebuilding an inline authenticator
  invalidates its sessions. Revocation state is process-local, so replicas cannot share sessions.

For delegating approved clients or proxy headers to UI-managed dynamic routes
(`dynamicOIDCClients` and `dynamicTrustedHeader`), see
[Admin UI](../operations/admin-ui.md#delegated-dynamic-authentication).

## Upstream authentication modes

Configure `routes[].auth.upstream`:

| Mode                    | Behavior                                                                                                                         | Guardrail                                                                     |
| ----------------------- | -------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------- |
| `passthrough` (default) | Forwards the request after stripping Alcatraz inbound credentials.                                                               | Allowed with any inbound mode.                                                |
| `injectHeader`          | Injects a static header (such as an API key from a `SecretRef`) inside `httputil.ReverseProxy.Rewrite` after hop-by-hop removal. | Rejects `auth.inbound.mode: none` unless `allowUnauthenticated: true` is set. |
| `mtls`                  | Presents `auth.upstream.mtls.certRef` and `auth.upstream.mtls.keyRef` when dialing the upstream TLS server.                      | Rejects `auth.inbound.mode: none` unless `allowUnauthenticated: true` is set. |

## Credential hygiene

Before forwarding any HTTP or gRPC request to an overlay upstream, Alcatraz:

1. Strips inbound `Authorization`, configured token headers, `trustedHeader` user/group headers,
   common client-controlled identity/forwarding headers (`Remote-User`, `X-Forwarded-*`,
   `X-Real-IP`, `Forwarded`), and all `X-Alcatraz-*` headers.
2. Strips request trailers (`req.Trailer`) so hop-by-hop smuggling cannot bypass header scrubbing.
3. Strips W3C `Traceparent` and `Tracestate` headers unless `spec.telemetry.propagateToUpstream:
   true`.
4. Never writes tokens, JWTs, private keys, or header values to audit logs, operational logs,
   Prometheus metrics, or OpenTelemetry spans.
