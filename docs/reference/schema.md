# Cell CRD Reference

A **Cell** is Alcatraz's declarative configuration unit for one isolated overlay proxy process.
All deployment targets share the same Kubernetes-style schema, `alcatraz.kclj.io/v1alpha1`
(`kind: Cell`), published both as a Kubernetes Custom Resource Definition (CRD,
`cells.alcatraz.kclj.io`) and as a standalone JSON Schema (`schema/cell.v1alpha1.json`) for
NixOS, Docker Compose, and CLI workflows.

[Download the generated JSON Schema](https://alcatraz.kclj.io/schema/cell.v1alpha1.json).
File decoding is strict. Kubernetes uses the generated structural schema and admission rules.
Warden and the cell also validate driver options and cross-field rules. Run `cell validate`
before submission to catch typos before Kubernetes can prune fields.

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

Controls the default bind address for route listeners, `health`, and `metrics`.

- **`address`** (`string`, optional): bind IP address (e.g. `192.168.50.10`). Defaults to all
  interfaces in the binary, which is suitable for containers and pods. On NixOS, `listen.address`
  is required with no default so firewall rules stay scoped to the DMZ interface.

Each route, `health`, and `metrics` block may override `address`.

## `spec.sources`

Cell-level inbound access controls inherited by every route unless overridden on the route.

- **`cidrs`** (`[]string`, required): list of allowed client CIDRs (IPv4 or IPv6). Connections
  from outside these ranges are dropped on accept (or per datagram for UDP/HTTP3).
- **`proxyProtocol`** (`object`, optional):
  - **`version`** (`"v2"`): PROXY protocol version. Only `v2` is supported.
  - **`trustedProxies`** (`[]string`, required when `proxyProtocol` is set): non-empty list of
    CIDRs allowed to send PROXY v2 headers. Peers outside `trustedProxies` are rejected
    immediately; they are never treated as direct clients.

## `spec.lifecycle`

Controls node identity persistence and teardown semantics.

- **`mode`** (`"ephemeral"` | `"persistent"`, defaults to persistent):
  - `ephemeral`: uses in-memory or disposable state, defaults to a 24-hour TTL, and calls `Deregister()` then
    `Close()` on `SIGTERM` or TTL expiry.
  - `persistent`: persists driver state under `--state-dir`, calls `Close()` only on `SIGTERM` so
    restarts preserve identity, and deregisters only on explicit teardown (`cell deregister`).
- **`ttl`** (`duration`, optional for `ephemeral`, defaults to 24h, forbidden for `persistent`): maximum lifetime of
  an ephemeral cell (e.g. `8h`, `24h`). Persisted to `deadline.json` in `--state-dir` across
  restarts and renewable via `cell renew`.

## `spec.overlay`

Selects the userspace overlay driver and its configuration.

- **`driver`** (`"tailscale"` | `"wireguard"` | `"netbird"`, required).
- **`credentialsRef`** (`SecretRef`, required for every driver): single-value reference to the
  overlay auth key or setup key.
- **`tailscale`** (`object`): `hostname`, `controlURL` (for Headscale), `tags`.
- **`wireguard`** (`object`): `addresses`, `mtu`, `peers[]` (`publicKey`,
  `presharedKeyRef`, `endpoint`, `allowedIPs`, `persistentKeepalive`), and `hosts` map.
- **`netbird`** (`object`): `deviceName`, `managementURL`, `hosts`.

See [Overlay Drivers](drivers.md) for per-driver validation rules.

## `spec.routes[]`

Each route declares one listening port and one upstream destination. HTTP and HTTPS routes may share a listener by host and path. TLS passthrough can share
by SNI. Shared HTTP/3 listeners are unsupported. Health, metrics and UI need their own TCP ports.

```yaml
routes:
  - name: photos
    listen:
      address: 192.168.50.10   # optional override
      port: 8443
      protocol: https          # tcp | udp | tls-passthrough | http | https | grpc
      http3: true              # optional; enables QUIC/HTTP3 alongside TCP on https routes
      sni: []                  # required non-empty list on tls-passthrough routes
      tls:
        certRef: { name: photos-cert, key: tls.crt }
        keyRef:  { name: photos-cert, key: tls.key }
    sources:                   # optional override of spec.sources
      cidrs: [192.168.10.0/24]
    upstream:
      host: photos.tail1234.ts.net
      port: 443
      tls:
        mode: reoriginate      # none | reoriginate
        serverName: photos.tail1234.ts.net
        caRef: { name: upstream-ca }
        clientCertRef: { name: client-tls, key: tls.crt }
        clientKeyRef:  { name: client-tls, key: tls.key }
    auth:
      inbound:
        mode: mtls             # none | token | trustedHeader | jwt | mtls
        # mode-specific block: token, trustedHeader, jwt, or mtls
      upstream:
        mode: passthrough      # passthrough | injectHeader | mtls
        allowUnauthenticated: false
    limits:
      maxConns: 256
      dialTimeout: 10s
      idleTimeout: 5m
      responseHeaderTimeout: 30s
      maxHeaderBytes: 65536
```

## `spec.health`, `spec.metrics`, and `spec.telemetry`

- **`health`** (`object`, optional): exposes `/healthz` and `/readyz` on `port`, scoped by
  `sources.cidrs`.
- **`metrics`** (`object`, optional): exposes Prometheus `/metrics` on its own dedicated `port`
  and `sources.cidrs` allowlist. Unset means disabled.
- **`telemetry`** (`object`, optional): configures OpenTelemetry OTLP trace export (`otlp.endpoint`,
  `otlp.protocol`, `otlp.insecure`, `sampleRate`, `propagateToUpstream`).

## Health checks and live policy

Set `upstream.healthCheck.enabled` to probe via the overlay every 30 seconds with a three-second
timeout. Override `interval` and `timeout` with Go durations. An empty path checks TCP. A
`path` checks HTTP status below 400 for plaintext HTTP backends using the upstream Host.
UDP has no probe. Optional probes do not determine listener readiness.

Use `limits.rateLimit.requestsPerSecond` and `burst` on L7 routes. Set
`auth.upstream.forwardIdentity` to pass verified identity. The optional `sources.crowdsec`
policy uses a LAPI endpoint and API key reference. Default Kubernetes admission excludes it.
See [Admin UI](../operations/admin-ui.md) for route ownership and edit constraints.

## `SecretRef` resolution

Every `SecretRef` (`{ name, key }`) resolves to exactly one value:

- **Kubernetes:** reads `Secret/<name>` key `<key>` (or the Secret name if `key` is omitted).
- **NixOS / Compose / CLI:** reads `<secrets-dir>/<name>` (or `<secrets-dir>/<name>/<key>` if
  `key` is set). Path traversal characters (`/`, `..`, `\`) in `name` or `key` are rejected.
