# Cell CRD and Schema Reference

A **Cell** is Alcatraz's declarative configuration unit for one isolated overlay proxy process.
All deployment targets share the same Kubernetes-style schema, `alcatraz.kclj.io/v1alpha1`
(`kind: Cell`), published both as a Kubernetes Custom Resource Definition (CRD,
`cells.alcatraz.kclj.io`) and as a standalone JSON Schema (`schema/cell.v1alpha1.json`) for
NixOS, Docker Compose, and CLI workflows.

Both `cell` and `warden` decode manifests strictly (`yaml.UnmarshalStrict` /
`DisallowUnknownFields`) so typos and unsupported fields fail immediately.

## Top-level structure

```yaml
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
  ui: ...                 # optional embedded Admin UI (mode: off | toggle | routes | networks | admin)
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

- **`mode`** (`"ephemeral"` | `"persistent"`, required):
  - `ephemeral`: uses in-memory or disposable state, requires `ttl`, and calls `Deregister()` then
    `Close()` on `SIGTERM` or TTL expiry.
  - `persistent`: persists driver state under `--state-dir`, calls `Close()` only on `SIGTERM` so
    restarts preserve identity, and deregisters only on explicit teardown (`cell deregister`).
- **`ttl`** (`duration`, required for `ephemeral`, forbidden for `persistent`): maximum lifetime of
  an ephemeral cell (e.g. `8h`, `24h`). Persisted to `deadline.json` in `--state-dir` across
  restarts and renewable via `cell renew`.

## `spec.overlay`

Selects the userspace overlay driver and its configuration.

- **`driver`** (`"tailscale"` | `"wireguard"` | `"netbird"`, required).
- **`credentialsRef`** (`SecretRef`, optional for `wireguard`): single-value reference to the
  overlay auth key or setup key.
- **`tailscale`** (`object`): `hostname`, `controlURL` (for Headscale), `tags`.
- **`wireguard`** (`object`): `privateKeyRef`, `address`, `dns`, `mtu`, `peers[]` (`publicKey`,
  `presharedKeyRef`, `endpoint`, `allowedIPs`, `persistentKeepalive`), and `hosts` map.
- **`netbird`** (`object`): `hostname`, `managementURL`.

See [Overlay Drivers](drivers.md) for per-driver validation rules.

## `spec.routes[]`

Each route declares one listening port and one upstream destination. Listen ports must be unique
across all routes (and distinct from `health.port` and `metrics.port`).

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

## `SecretRef` resolution

Every `SecretRef` (`{ name, key }`) resolves to exactly one value:

- **Kubernetes:** reads `Secret/<name>` key `<key>` (or `value` if `key` is omitted).
- **NixOS / Compose / CLI:** reads `<secrets-dir>/<name>` (or `<secrets-dir>/<name>/<key>` if
  `key` is set). Path traversal characters (`/`, `..`, `\`) in `name` or `key` are rejected.
