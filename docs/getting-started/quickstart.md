# Quickstart

This guide builds the `cell` binary from source, validates a `Cell` manifest (the
`alcatraz.kclj.io/v1alpha1` schema shared with the Kubernetes Custom Resource Definition), and
runs a local userspace cell.

## Try the local demonstration first

Run `go test -v -count=1 -run '^TestLocalDemo$' ./internal/cell` from the checkout.
It starts an HTTP service and two routes on loopback, prints their responses and audit events,
then expires the demo and closes the listeners. A local test driver supplies the backend.
No credentials or network membership are needed. This demonstrates forwarding only.

## Prerequisites

- Go 1.27+ (or `mise install` in the repository root to install the pinned toolchain).
- For the following example, a Tailscale or Headscale auth key and a known HTTP service on a peer.
  Replace `status.tail1234.ts.net` and port 80 with its actual peer name and port. Choose a
  URL whose expected response you know. Use an isolated test host for a third-party network.

This walkthrough uses Tailscale. The repository also includes
`examples/netbird.yaml` and `examples/wireguard.yaml` with the same local HTTP route.
Replace the example peer details and provide your own setup key or private key.
The WireGuard example also needs your network addresses and an actual peer endpoint.

## 1. Build the binaries

```sh
go build -o ./bin/cell ./cmd/cell
go build -o ./bin/warden ./cmd/warden
```

## 2. Create a secrets directory

Every `SecretRef` in a Cell manifest resolves to a single file on disk (or a Kubernetes Secret key
when deployed via `warden`). Secret values are never embedded in YAML or environment variables.

With a key, the file resolver tries `<name>/<key>`, `<name>.<key>` and then `<name>`
under the secrets directory. Without a key it uses `<name>` alone.

```sh
mkdir -m 0700 ./secrets
printf '%s' 'tskey-auth-...' > ./secrets/partner-ts-authkey
chmod 0600 ./secrets/partner-ts-authkey
```

## 3. Write a Cell manifest

Copy `examples/quickstart.yaml` to `cell.yaml` and update the upstream. The example is shown below.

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

`cell validate` runs strict YAML decoding (unknown fields are rejected), schema validation, and
driver-specific checks:

```sh
./bin/cell validate --config ./cell.yaml
```

Expected output:

```text
cell "partner-ts" (tailscale) is valid
```

## 5. Run the cell

```sh
./bin/cell --config ./cell.yaml --state-dir ./state --secrets-dir ./secrets
```

Once the overlay driver reports ready, `/readyz` on `health.port` returns `200 OK`:

```sh
curl -fsS http://127.0.0.1:8081/readyz
curl -fsS http://127.0.0.1:8080/
```

Structured JSON audit logs are written to `stdout` (one event per connection or HTTP request), and
operational logs are written to `stderr`.

Expect `ready` from the first request and your service's response from the second.
If the process exits, use `cell doctor --offline -c cell.yaml --secrets-dir ./secrets`.
If readiness succeeds but the route fails, check the peer name, service port and the
upstream's expected HTTP or HTTPS transport.

## 6. Stop the cell

Press `Ctrl-C` (`SIGINT`) or send `SIGTERM`. Because `lifecycle.mode` is `ephemeral`, the cell
calls `Deregister()` to log out of the overlay before calling `Close()`.

The original deadline stays in `./state/deadline.json`. A new run reuses it until you renew.

For production deployments, place cells in an isolated DMZ VLAN, Docker bridge, or Kubernetes
namespace. See the [NixOS](../deploy/homelab-nixos.md), [Docker Compose](../deploy/compose.md),
and [Kubernetes](../deploy/kubernetes.md) guides.
