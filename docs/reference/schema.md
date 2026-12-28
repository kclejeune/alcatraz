# Cell CRD and Schema

A **Cell** (`alcatraz.kclj.io/v1alpha1`, `kind: Cell`) is the declarative configuration unit for
one isolated overlay proxy process. The same schema drives the Kubernetes Custom Resource
Definition (`cells.alcatraz.kclj.io`) and the standalone JSON Schema
([download `cell.v1alpha1.json`](https://alcatraz.kclj.io/schema/cell.v1alpha1.json)) used by
NixOS, Docker Compose, and the CLI.

File decoding rejects unknown fields strictly. Kubernetes enforces the structural schema and
`ValidatingAdmissionPolicy`, while `warden` and `cell` run identical driver and cross-field
checks. Run `cell validate` before applying manifests so typos fail before Kubernetes prunes
unknown fields.

## Top-level structure

```text
apiVersion: alcatraz.kclj.io/v1alpha1
kind: Cell
metadata:
  name: partner-ts        # DNS-1123 label (lowercase alphanumeric and '-')
  namespace: alcatraz-dmz # optional on NixOS/Compose; required on Kubernetes
spec:
  enabled: true           # default true; false disables cell without deleting config
  role: dialer            # dialer (default) | overlay-listener
  listen: ...
  health: ...
  metrics: ...
  ui: ...                 # optional embedded Admin UI (mode: off | view | toggle | routes | networks | admin)
  telemetry: ...
  sources: ...
  lifecycle: ...
  overlay: ...
  routes: [...]
```

## `spec.listen`

Controls the default bind address for route listeners, `health`, and `metrics`. Any route,
`health`, or `metrics` block can override `address`.

| Field     | Type     | Requirement                           | Behavior                                                                                                                                                                  |
| --------- | -------- | ------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `address` | `string` | Optional in binary; required on NixOS | Bind IP (for example, `192.168.50.10`). Defaults to all interfaces in the binary for containers and pods; required on NixOS to scope firewall rules to the DMZ interface. |

## `spec.sources`

Cell-level inbound access controls inherited by every route unless overridden on the route.

| Field                          | Type       | Requirement                   | Behavior                                                                                                                                  |
| ------------------------------ | ---------- | ----------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------- |
| `cidrs`                        | `[]string` | Required                      | Allowed client IPv4/IPv6 CIDRs. Connections from unlisted addresses drop on accept (or per datagram for UDP and HTTP/3).                  |
| `proxyProtocol.version`        | `"v2"`     | Optional                      | PROXY protocol version (an L4 header carrying the original client IP from a load balancer). Only `v2` is supported.                       |
| `proxyProtocol.trustedProxies` | `[]string` | Required with `proxyProtocol` | Non-empty CIDR list permitted to send PROXY v2 headers. Peers outside this list drop immediately and are never treated as direct clients. |
| `crowdsec`                     | `object`   | Optional                      | CrowdSec LAPI endpoint and API key `SecretRef`. Rejected by default Kubernetes admission.                                                 |

## `spec.lifecycle`

Controls overlay node identity persistence and teardown semantics. See
[Lifecycle and State](../operations/lifecycle.md) for TTL renewal, teardown, and reload rules.

| Field  | Type                            | Default                                       | Behavior                                                                                                                                                                                                                                                            |
| ------ | ------------------------------- | --------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `mode` | `"ephemeral"` \| `"persistent"` | `"persistent"`                                | `ephemeral` uses disposable state and logs out of the overlay (`Deregister()`) before stopping (`Close()`) on `SIGTERM` or TTL expiry. `persistent` stores state in `--state-dir`, stops locally (`Close()`) on `SIGTERM`, and logs out only via `cell deregister`. |
| `ttl`  | Go duration                     | `24h` (`ephemeral`); forbidden (`persistent`) | Maximum lifetime for an ephemeral cell (for example, `8h`, `24h`). Persisted to `deadline.json` in `--state-dir` across restarts and renewable via `cell renew`.                                                                                                    |

## `spec.overlay`

Selects the userspace overlay driver and its driver-specific parameters. See
[Overlay Drivers](drivers.md) for per-driver validation rules.

| Field            | Type                                          | Requirement     | Behavior                                                                                                                  |
| ---------------- | --------------------------------------------- | --------------- | ------------------------------------------------------------------------------------------------------------------------- |
| `driver`         | `"tailscale"` \| `"wireguard"` \| `"netbird"` | Required        | Userspace overlay driver.                                                                                                 |
| `credentialsRef` | `SecretRef`                                   | Required        | Single-value reference to the overlay auth key, private key, or setup key.                                                |
| `tailscale`      | `object`                                      | For `tailscale` | `hostname`, `controlURL` (Headscale), `tags`.                                                                             |
| `wireguard`      | `object`                                      | For `wireguard` | `addresses`, `mtu`, `peers[]` (`publicKey`, `presharedKeyRef`, `endpoint`, `allowedIPs`, `persistentKeepalive`), `hosts`. |
| `netbird`        | `object`                                      | For `netbird`   | `deviceName`, `managementURL`, `hosts`.                                                                                   |

## `spec.routes[]`

Each route declares one listening port and one upstream destination. See
[Protocols and Routing](protocols.md) and [Authentication](authentication.md) for per-protocol
and per-mode details:

- Multiple `http` or `https` routes can share a `(listen.address, listen.port)` tuple by host and
  path.
- Multiple `tls-passthrough` routes can share a port by SNI.
- Shared HTTP/3 listeners are unsupported.
- `health`, `metrics`, and `ui` require dedicated TCP ports.

Annotated route example covering TLS termination, upstream re-origination, mTLS auth, and limits:

```yaml
routes:
  - name: photos
    listen:
      address: 192.168.50.10 # optional override
      port: 8443
      protocol: https # tcp | udp | tls-passthrough | http | https | grpc
      http3: true # optional; enables QUIC/HTTP3 alongside TCP on https routes
      sni: [] # required non-empty list on tls-passthrough routes
      tls:
        certRef: { name: photos-cert, key: tls.crt }
        keyRef: { name: photos-cert, key: tls.key }
    sources: # optional override of spec.sources
      cidrs: [192.168.10.0/24]
    upstream:
      host: photos.tail1234.ts.net
      port: 443
      tls:
        mode: reoriginate # none | reoriginate
        serverName: photos.tail1234.ts.net
        caRef: { name: upstream-ca }
        clientCertRef: { name: client-tls, key: tls.crt }
        clientKeyRef: { name: client-tls, key: tls.key }
    auth:
      inbound:
        mode: mtls # none | basic | password | token | trustedHeader | jwt | mtls | oidc | overlayIdentity
        # mode-specific block
      upstream:
        mode: passthrough # passthrough | injectHeader | mtls
        allowUnauthenticated: false
    limits:
      maxConns: 256
      dialTimeout: 10s
      idleTimeout: 5m
      responseHeaderTimeout: 30s
      maxHeaderBytes: 65536
```

Optional route policy fields:

- **Upstream probes (`upstream.healthCheck`):** set `enabled: true` to probe the upstream through
  the overlay every `30s` with a `3s` timeout (override `interval` and `timeout` with Go
  durations). An empty `path` runs a TCP probe; a non-empty `path` checks for HTTP status `< 400`
  on plaintext HTTP backends using the upstream `Host`. UDP routes have no probe. Probe status is
  informational and does not gate listener readiness.
- **L7 rate limiting (`limits.rateLimit`):** set `requestsPerSecond` and `burst` on L7 routes.
- **Identity forwarding (`auth.upstream.forwardIdentity`):** forwards the verified inbound
  identity to the upstream when explicitly enabled.
- **Dynamic UI routes:** see [Admin UI](../operations/admin-ui.md) for route ownership and edit
  constraints.

## `spec.health`, `spec.metrics`, and `spec.telemetry`

See [Observability](../operations/observability.md) for audit log schemas, metric definitions,
and OTLP trace behavior.

| Block       | Required | Purpose                                                                                                                              |
| ----------- | -------- | ------------------------------------------------------------------------------------------------------------------------------------ |
| `health`    | Optional | Exposes `/healthz` and `/readyz` on `port`, restricted by `sources.cidrs`.                                                           |
| `metrics`   | Optional | Exposes Prometheus `/metrics` on a dedicated `port` and `sources.cidrs` allowlist; disabled when unset.                              |
| `telemetry` | Optional | Configures OpenTelemetry OTLP trace export (`otlp.endpoint`, `otlp.protocol`, `otlp.insecure`, `sampleRate`, `propagateToUpstream`). |

## `SecretRef` resolution

Every `SecretRef` (`{ name, key }`) resolves to exactly one value and rejects path traversal
characters (`/`, `..`, `\`) in `name` or `key`:

- **Kubernetes:** reads `Secret/<name>` key `<key>` (or `<name>` if `key` is omitted).
- **NixOS, Docker Compose, and CLI:** reads `<secrets-dir>/<name>/<key>` (falling back to
  `<secrets-dir>/<name>.<key>` and `<secrets-dir>/<name>`) when `key` is set, or
  `<secrets-dir>/<name>` when `key` is omitted.
