# CLI Reference

Release binaries and container images ship the single unified **`alcatraz`** binary with `cell`,
`warden`, and `version` subcommands. Standalone `cell` (`./cmd/cell`) and `warden` (`./cmd/warden`)
binaries remain available from source and Nix builds and expose the same respective command trees.

Run `alcatraz cell` without a subcommand to start a manifest. `SIGINT` and `SIGTERM` stop the
cell; `SIGHUP` applies supported manifest edits and then refreshes file-backed listener
certificates. See [Lifecycle and State](../operations/lifecycle.md) for restart-only fields.

## Common workflows

```sh
alcatraz cell plan -c proposed.yaml --against running.yaml --state-dir ./state
alcatraz cell doctor -c proposed.yaml --offline --json --secrets-dir ./secrets --state-dir ./state
alcatraz cell state export -c cell.yaml --state-dir ./state > changes.json
alcatraz cell state import -c cell.yaml --state-dir ./new-state --input changes.json
alcatraz cell state promote -c cell.yaml --state-dir ./state --route photos > proposed.yaml
```

- **`alcatraz cell plan`:** compares two manifest files with the same saved UI overrides without
  querying a running process. A deployment override may supersede the file deadline.
- **`alcatraz cell doctor`:** validates local references and the first PEM certificate in each
  certificate input (plus network checks when `--offline` is omitted). Without a manifest, an
  explicit secrets directory, or `CREDENTIALS_DIRECTORY`, the directory check is skipped. For the
  shared `/run/secrets` mount, `doctor` checks directory availability and referenced files; other
  credential directories must be private. Review output before sharing secret names and paths.
- **`alcatraz cell state import`:** previews merged routes. Pass `--apply` on a stopped cell with
  an empty UI store. The bundle carries route definitions and overrides only.
- **`alcatraz cell state promote`:** emits YAML without modifying state. To activate it, stop the
  cell, back up `ui-state.json`, remove promoted entries from the bundle, and import the remaining
  changes into an empty store. Check `alcatraz cell plan` before restarting, and preserve the
  existing identity and deadline directory.
- **Edge and Kubernetes guides:** edge exports are sketches for HTTP listeners with explicit
  hostnames; supply transport and authentication settings separately. See
  [Reverse Proxies](../deploy/reverse-proxies.md) and [Kubernetes](../deploy/kubernetes.md) for
  renewal and offline deadline workflows.

<!-- Generated with python3 test/generate-cli.py build/alcatraz -->

## `alcatraz`

```text
Alcatraz userspace overlay proxy cell and Kubernetes controller

Usage:
  alcatraz [command]

Available Commands:
  cell        Alcatraz single-direction userspace overlay proxy
  completion  Generate the autocompletion script for the specified shell
  help        Help about any command
  version     Print alcatraz version
  warden      Alcatraz Kubernetes controller and manifest renderer for Cell resources

Flags:
  -h, --help   help for alcatraz

Use "alcatraz [command] --help" for more information about a command.
```

### `alcatraz cell`

```text
Alcatraz single-direction userspace overlay proxy

Usage:
  alcatraz cell [flags]
  alcatraz cell [command]

Available Commands:
  deregister  Load persisted cell state and deregister the peer from its overlay
  doctor      Run pre-flight config, secret permission, and DMZ egress isolation checks
  export      Sketch HTTP edge routing (review TLS and authentication manually) from a Cell manifest
  plan        Explain effective routes and compare with a previous manifest offline
  renew       Renew the persisted TTL deadline for an ephemeral cell
  state       Review or restore UI state without copying overlay identity or deadlines
  up          Start an ad-hoc cell as a hardened transient systemd unit in alcatraz.slice
  validate    Validate a Cell YAML configuration file
  version     Print cell version

Flags:
  -c, --config string           Path to Cell YAML configuration file
      --egress-canary strings   Additional host:port targets to probe when --require-egress-filter is enabled (must be unreachable)
      --expires-at string       Override ephemeral TTL deadline (RFC3339)
  -h, --help                    help for cell
      --require-egress-filter   Probe cloud metadata (IPv4/IPv6) and configured canary endpoints at startup and exit if reachable
      --secrets-dir string      Directory for secret files (defaults to $CREDENTIALS_DIRECTORY or /run/secrets)
      --state-dir string        Directory for persistent state and TTL deadline (default "/var/lib/alcatraz")

Use "alcatraz cell [command] --help" for more information about a command.
```

#### `alcatraz cell deregister`

```text
Load persisted cell state and deregister the peer from its overlay

Usage:
  alcatraz cell deregister [flags]

Flags:
  -c, --config string        Path to Cell YAML configuration file
  -h, --help                 help for deregister
      --secrets-dir string   Directory for secret files
      --state-dir string     Directory containing persisted cell state (default "/var/lib/alcatraz")
```

#### `alcatraz cell doctor`

```text
Run pre-flight config, secret permission, and DMZ egress isolation checks

Usage:
  alcatraz cell doctor [flags]

Flags:
      --canary strings       Additional trusted-network ip:port canary target(s) that must be unreachable from this host
  -c, --config string        Path to Cell YAML configuration file
  -h, --help                 help for doctor
      --json                 Emit machine-readable checks
      --offline              Check local inputs only, without network calls
      --secrets-dir string   Directory for secret files
      --state-dir string     Check an existing state directory for write access
```

#### `alcatraz cell export`

```text
Sketch HTTP edge routing (review TLS and authentication manually) from a Cell manifest

Usage:
  alcatraz cell export <caddy|traefik|nginx> [flags]

Flags:
      --cell-addr string   DMZ IP/host of the Alcatraz cell (defaults to spec.listen.address)
  -c, --config string      Path to Cell YAML configuration file
  -h, --help               help for export
```

#### `alcatraz cell plan`

```text
Explain effective routes and compare with a previous manifest offline

Usage:
  alcatraz cell plan [flags]

Flags:
      --against string     Previous manifest to compare
  -c, --config string      Cell manifest
  -h, --help               help for plan
      --state-dir string   Include persisted UI overrides and file deadline
```

#### `alcatraz cell renew`

```text
Renew the persisted TTL deadline for an ephemeral cell

Usage:
  alcatraz cell renew [flags]

Flags:
  -h, --help               help for renew
      --state-dir string   Directory containing persisted TTL deadline (default "/var/lib/alcatraz")
      --ttl string         New TTL duration (e.g. 8h) (default "24h")
```

#### `alcatraz cell state`

```text
Review or restore UI state without copying overlay identity or deadlines

Usage:
  alcatraz cell state <export|import|promote> [flags]

Flags:
      --apply              Install into an empty UI store on a stopped cell
  -c, --config string      Cell manifest
  -h, --help               help for state
      --input string       Bundle to preview or import
      --route strings      Promote selected routes only
      --state-dir string   Offline cell state directory
```

#### `alcatraz cell up`

```text
Start an ad-hoc cell as a hardened transient systemd unit in alcatraz.slice

Usage:
  alcatraz cell up [flags]

Flags:
  -f, --config string        Path to Cell YAML configuration file
  -h, --help                 help for up
      --secrets-dir string   Directory for secret files
      --ttl string           Override ephemeral TTL duration (e.g. 8h)
```

#### `alcatraz cell validate`

```text
Validate a Cell YAML configuration file

Usage:
  alcatraz cell validate [flags]

Flags:
  -c, --config string   Path to Cell YAML configuration file
  -h, --help            help for validate
```

#### `alcatraz cell version`

```text
Print cell version

Usage:
  alcatraz cell version [flags]

Flags:
  -h, --help   help for version
```

### `alcatraz version`

```text
Print alcatraz version

Usage:
  alcatraz version [flags]

Flags:
  -h, --help   help for version
```

### `alcatraz warden`

```text
Alcatraz Kubernetes controller and manifest renderer for Cell resources

Usage:
  alcatraz warden [command]

Available Commands:
  fleet       Serve the read-only multi-cell Fleet Dashboard by polling cell Admin UI APIs
  render      Render hardened Kubernetes manifests for a Cell YAML resource
  run         Run the live Kubernetes Cell controller
  version     Print warden version

Flags:
  -h, --help   help for warden

Use "alcatraz warden [command] --help" for more information about a command.
```

#### `alcatraz warden fleet`

```text
Serve the read-only multi-cell Fleet Dashboard by polling cell Admin UI APIs

Usage:
  alcatraz warden fleet [flags]

Flags:
  -c, --config string        Path to fleet YAML config
  -h, --help                 help for fleet
      --secrets-dir string   Directory for secret files
```

#### `alcatraz warden render`

```text
Render hardened Kubernetes manifests for a Cell YAML resource

Usage:
  alcatraz warden render [flags]

Flags:
  -c, --config string          Path to Cell YAML resource
      --deregister-job         Render the persistent-cell deregister Job
      --expires-at string      Required RFC3339 deadline for ephemeral cells
  -h, --help                   help for render
      --image string           Cell container image (default "ghcr.io/kclejeune/alcatraz:v0.1.0")
  -n, --namespace string       Target namespace override (defaults to metadata.namespace)
      --require-image-digest   Require --image to be pinned by @sha256: digest
```

#### `alcatraz warden run`

```text
Run the live Kubernetes Cell controller

Usage:
  alcatraz warden run [flags]

Flags:
      --fleet-config string        Path to fleet YAML config providing sources, auth, and TLS/trustedEdge for the controller-backed Fleet Dashboard
      --fleet-listen string        Optional loopback address:port (or override with --fleet-config) to serve the read-only Fleet Dashboard over watched Cell CRs
      --fleet-secrets-dir string   Directory for secret files referenced by --fleet-config
  -h, --help                       help for run
      --image string               Cell container image (default "ghcr.io/kclejeune/alcatraz:v0.1.0")
      --kubeconfig string          Path to kubeconfig (defaults to in-cluster config)
      --namespaces strings         Namespaces to watch (empty watches all namespaces)
      --require-image-digest       Require --image to be pinned by @sha256: digest
      --resync duration            Reconciliation resync interval (default 30s)
```

#### `alcatraz warden version`

```text
Print warden version

Usage:
  alcatraz warden version [flags]

Flags:
  -h, --help   help for version
```
