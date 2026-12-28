# Quickstart

Run the zero-credential loopback demo to see Alcatraz forward traffic and emit audit logs in under
a minute, or build `cell` from source and forward an HTTP service from a live Tailscale or
Headscale peer.

## Local loopback demo

Run the built-in loopback demonstration to verify forwarding and audit output without credentials
or overlay membership:

```sh
go test -v -count=1 -run '^TestLocalDemo$' ./internal/cell
```

The test starts an in-memory test driver with an HTTP backend and two loopback routes, prints the
forwarded responses and JSON audit events, expires the cell TTL, closes the listeners, and exits
with `PASS`.

## Prerequisites

- **Toolchain:** Go 1.27+ (or run `mise install` in the repository root for the pinned version).
- **Overlay target:** for the Tailscale walkthrough below, a Tailscale or Headscale auth key and
  an HTTP service reachable on a peer. Replace `status.tail1234.ts.net` and port `80` with your
  peer name and port.
- **Isolation:** use an isolated test host when connecting to a third-party network.

The repository also includes `examples/netbird.yaml` and `examples/wireguard.yaml` with the same
local HTTP route. Replace the example peer details and supply your own setup key or private key
(WireGuard also requires your overlay interface addresses and a real peer endpoint).

## 1. Build the binary

Build the unified `alcatraz` binary (it provides `alcatraz cell`, `alcatraz warden`, and
`alcatraz version`):

```sh
go build -o ./bin/alcatraz ./cmd/alcatraz
```

## 2. Create a secrets directory

Every `SecretRef` resolves to a single file on disk (or a Kubernetes Secret key under `warden`).
Never embed secret values in YAML or environment variables.

When `key` is set, the file resolver checks `<name>/<key>`, `<name>.<key>`, and `<name>` under
`--secrets-dir`. When `key` is omitted, it reads `<name>`.

```sh
mkdir -m 0700 ./secrets
printf '%s' 'tskey-auth-...' > ./secrets/partner-ts-authkey
chmod 0600 ./secrets/partner-ts-authkey
```

## 3. Write a Cell manifest

Copy `examples/quickstart.yaml` to `cell.yaml` and replace `upstream.host` and `upstream.port`
with your target service. This manifest binds only to `127.0.0.1`, joins Tailscale for 2 hours as
an ephemeral node, and forwards `127.0.0.1:8080` to the declared peer:

```yaml
apiVersion: alcatraz.kclj.io/v1alpha1
kind: Cell
metadata:
  name: partner-ts
spec:
  listen:
    address: 127.0.0.1
  health:
    port: 8081
    sources:
      cidrs: [127.0.0.1/32]
  overlay:
    driver: tailscale
    credentialsRef:
      name: partner-ts-authkey
    tailscale:
      hostname: alcatraz-local
  lifecycle:
    mode: ephemeral
    ttl: 2h
  sources:
    cidrs: [127.0.0.1/32]
  routes:
    - name: status-page
      listen:
        port: 8080
        protocol: http
      upstream:
        host: status.tail1234.ts.net
        port: 80
      auth:
        inbound:
          mode: none
```

## 4. Validate the manifest

`alcatraz cell validate` runs strict YAML decoding (rejecting unknown fields), schema validation,
and driver-specific checks:

```sh
./bin/alcatraz cell validate --config ./cell.yaml
```

Expected output:

```text
cell "partner-ts" (tailscale) is valid
```

## 5. Start and verify the cell

```sh
./bin/alcatraz cell --config ./cell.yaml --state-dir ./state --secrets-dir ./secrets
```

Structured JSON audit logs write to `stdout` (one event per connection or HTTP request);
operational logs write to `stderr`.

Once the overlay driver reports ready, verify readiness and the forwarded route from a second
terminal:

```sh
curl -fsS http://127.0.0.1:8081/readyz
curl -fsS http://127.0.0.1:8080/
```

Expected output: `ready` from `/readyz`, followed by the upstream service response from port
`8080`.

- **If `cell` exits at startup:** run
  `./bin/alcatraz cell doctor --offline -c cell.yaml --secrets-dir ./secrets` to check manifest
  fields, secret permissions, and local certificate inputs.
- **If `/readyz` succeeds but the route fails:** verify the peer name, upstream port, and whether
  the upstream expects HTTP or HTTPS (`upstream.tls.mode: reoriginate`).

## 6. Stop the cell

Press `Ctrl-C` (`SIGINT`) or send `SIGTERM`. Because `lifecycle.mode` is `ephemeral`, `cell` logs
the node out of the overlay (`Deregister()`) before shutting down the local process (`Close()`).

The original expiry timestamp stays recorded in `./state/deadline.json`, so restarting the cell
cannot silently extend its 2-hour TTL until you explicitly run `alcatraz cell renew`.

## Next steps

For production deployments, place cells in an isolated DMZ VLAN, Docker bridge, or Kubernetes
namespace:

- [NixOS Deployment](../deploy/homelab-nixos.md)
- [Docker Compose Deployment](../deploy/compose.md)
- [Kubernetes Deployment](../deploy/kubernetes.md)
- [AWS Transit Gateway](../deploy/aws-tgw.md)
