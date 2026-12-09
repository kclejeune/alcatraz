# CLI Reference

Alcatraz ships two static Go binaries:

- **`cell`:** runs a single isolated overlay proxy process, validates manifests, manages TTLs, and
  deregisters persistent peers.
- **`warden`:** Kubernetes controller and manifest renderer for `alcatraz.kclj.io/v1alpha1` `Cell`
  custom resources.

## `cell`

Running `cell` without a subcommand starts the proxy runtime for a single `Cell` manifest.

```sh
cell --config <path> [flags]
```

| Flag | Default | Description |
| --- | --- | --- |
| `-c`, `--config` | (required) | Path to a `Cell` YAML configuration file. |
| `--state-dir` | `/var/lib/alcatraz` | Directory for persistent driver state and ephemeral TTL deadline. |
| `--secrets-dir` | `$CREDENTIALS_DIRECTORY` or `/run/secrets` | Directory for resolving `SecretRef` files. |
| `--expires-at` | (none) | Override the ephemeral TTL deadline with an RFC3339 timestamp. |
| `--require-egress-filter` | `false` | Probe `169.254.169.254` at startup and abort if cloud metadata responds. |

### Signals

- **`SIGTERM` / `SIGINT`:** initiates graceful shutdown. Ephemeral cells call `Deregister()` then
  `Close()`. Persistent cells call `Close()` only so restarts preserve node identity.
- **`SIGHUP`:** reloads TLS certificates and keys (`certRef` and `keyRef`) in place without
  dropping the overlay connection.

### `cell validate`

Decodes a manifest strictly (`yaml.UnmarshalStrict`) and runs both schema and driver validation
without starting the overlay.

```sh
cell validate --config <path>
```

### `cell deregister`

Loads persisted driver state for a stopped persistent cell and logs the peer out of the overlay
control plane (`Driver.Deregister`).

```sh
cell deregister --config <path> [--state-dir /var/lib/alcatraz] [--secrets-dir <dir>]
```

Stop the running `cell` process before running `cell deregister` so state files are not locked.
On Kubernetes, `warden` runs this command automatically as a finalizer Job when a persistent `Cell`
is deleted.

### `cell renew`

Extends the persisted deadline file (`deadline.json`) for an ephemeral cell. Restart the cell
service after renewing so the runtime picks up the new deadline.

```sh
cell renew --state-dir /var/lib/alcatraz/<name> --ttl 8h
```

| Flag | Default | Description |
| --- | --- | --- |
| `--state-dir` | `/var/lib/alcatraz` | Directory containing the persisted TTL deadline. |
| `--ttl` | `24h` | New TTL duration from now (Go duration syntax, e.g. `8h`, `30m`). |

### `cell up`

Launches an ad-hoc cell as a hardened transient systemd unit inside `alcatraz.slice` using
`systemd-run`. Useful for temporary access on a NixOS or systemd host without editing system
configuration.

```sh
sudo cell up -f ./cell.yaml [--ttl 8h] [--secrets-dir ./secrets]
```

| Flag | Default | Description |
| --- | --- | --- |
| `-f`, `--config` | (required) | Path to a `Cell` YAML configuration file. |
| `--ttl` | (manifest TTL) | Override ephemeral TTL duration from now. |
| `--secrets-dir` | (none) | Directory for resolving `SecretRef` files. |

### `cell version`

Prints the build version string.

---

## `warden`

`warden` reconciles `Cell` custom resources into hardened Kubernetes Deployments, Services,
ServiceAccounts, and default-deny NetworkPolicies. It never handles data-plane traffic.

### `warden run`

Starts the live Kubernetes controller loop.

```sh
warden run [flags]
```

| Flag | Default | Description |
| --- | --- | --- |
| `--kubeconfig` | (in-cluster config) | Path to a kubeconfig file for out-of-cluster execution. |
| `--namespaces` | (all namespaces) | Comma-separated list of namespaces to watch. |
| `--image` | `ghcr.io/kclejeune/alcatraz-cell:latest` | Container image used for reconciled cell pods. |
| `--resync` | `30s` | Controller reconciliation resync interval. |

### `warden render`

Renders the hardened Kubernetes manifests for a `Cell` YAML file to `stdout` without connecting to
a cluster. Useful for GitOps pipelines and offline inspection.

```sh
warden render --config <path> [flags]
```

| Flag | Default | Description |
| --- | --- | --- |
| `-c`, `--config` | (required) | Path to a `Cell` YAML file. |
| `--image` | `ghcr.io/kclejeune/alcatraz-cell:latest` | Cell container image. |
| `-n`, `--namespace` | (manifest namespace) | Target Kubernetes namespace override. |
| `--expires-at` | (none) | Optional RFC3339 expiry timestamp passed to the cell container. |
| `--deregister-job` | `false` | Render the persistent-cell teardown `Job` instead of the runtime resources. |

### `warden version`

Prints the build version string.
