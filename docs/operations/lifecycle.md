# Lifecycle and State

Alcatraz separates **stopping a cell** (`Driver.Close`) from **removing its peer identity from the
overlay** (`Driver.Deregister`). Because `SIGTERM` alone cannot distinguish a routine restart from
an explicit decommission, `spec.lifecycle.mode` governs what happens on shutdown and expiry.

## Ephemeral vs. persistent cells

| Event                | Ephemeral (`mode: ephemeral`)  | Persistent (`mode: persistent`)          |
| -------------------- | ------------------------------ | ---------------------------------------- |
| `SIGTERM` / `SIGINT` | `Deregister()`, then `Close()` | `Close()` only (identity preserved)      |
| TTL expiry           | `Deregister()`, then `Close()` | Not applicable (`ttl` forbidden)         |
| Explicit teardown    | `Deregister()`, then `Close()` | Stop process, then run `cell deregister` |

```mermaid
stateDiagram-v2
    [*] --> Running : Start cell (ephemeral writes deadline.json)
    Running --> Running : Ephemeral restart (reuses deadline.json) or cell renew
    Running --> Deregistering : SIGTERM or TTL expiry (ephemeral)
    Deregistering --> Removed : Close sessions + Driver.Deregister() + Close()
    Running --> Stopped : SIGTERM (persistent, state dir unlocked)
    Stopped --> Running : Restart (identity preserved)
    Stopped --> Removed : cell deregister / K8s finalizer Job
    Removed --> [*]
```

_Ephemeral cells always deregister on shutdown or TTL expiry; persistent cells preserve identity
across restarts and deregister only after the process stops and unlocks `--state-dir`._

## Ephemeral TTLs

Ephemeral cells default to a `24h` lifetime. Override with `spec.lifecycle.ttl` (for example,
`8h` or `24h`):

- On first startup, `cell` writes the computed expiry timestamp to `deadline.json` inside
  `--state-dir` so a crash or restart never silently extends the TTL.
- Passing `--expires-at <RFC3339>` overrides the persisted deadline (used by `warden` and
  `cell up`).
- When the deadline elapses, the runtime cancels the context, closes active TCP, UDP,
  TLS-passthrough, and HTTP/gRPC sessions promptly, calls `Deregister()`, and exits cleanly.
- To extend an active or expired ephemeral cell, run `cell renew --state-dir <dir> --ttl <duration>`
  and restart the service.

## Persistent cell teardown

Decommissioning a persistent cell is a two-step operation because `SIGTERM` only calls `Close()`:

1. Stop the running `cell` process so `--state-dir` is unlocked.
2. Run `cell deregister --config <path> --state-dir <dir>` to load the persisted node key and log
   out of the overlay control plane.

On Kubernetes, `warden` attaches a finalizer to persistent `Cell` resources. Deleting the `Cell`
scales the `Deployment` to `0`, waits for pods to terminate, runs a one-shot `Job` executing
`cell deregister`, and removes the finalizer only after the `Job` completes.

Drivers without a control-plane logout RPC (`wireguard` and `netbird`) report
`Caps.Deregister = false`; `cell deregister` logs a notice and exits cleanly so teardown
automation remains uniform.

## Reload, rotation, and backup boundaries

Changes take effect through live reload, file polling, or a full process restart depending on the
field:

| Change                                                                                                        | How it takes effect                        |
| ------------------------------------------------------------------------------------------------------------- | ------------------------------------------ |
| Routes, source policies, UI ACLs, and enabled UI ceilings                                                     | `SIGHUP` or Admin UI reload                |
| File-backed route server certificate and key                                                                  | File polling or explicit reload (`SIGHUP`) |
| Upstream client mTLS certificate and key                                                                      | File polling                               |
| Client CA, upstream CA, auth input, or systemd credential                                                     | Process restart for a guaranteed refresh   |
| Identity, role, cell enablement, lifecycle, default bind, health, metrics, telemetry, UI listener, or UI auth | Process restart                            |

```mermaid
stateDiagram-v2
    [*] --> Loaded : Load manifest and server certs
    Loaded --> Reloading : Cert file change or SIGHUP
    Reloading --> Loaded : Valid manifest - swap routes and certs (conns stay open)
    Reloading --> Loaded : Invalid manifest - reject (live listeners unchanged)
    Loaded --> Restarting : Restart-only field or systemd credential update
    Restarting --> Loaded : Service restart
```

_Manifest validation always runs before certificate refresh so invalid edits never disturb live
listeners._

Operational rules for reload and backup:

- **Partial reload failure:** if certificate refresh fails after a manifest reload commits, the
  error is logged separately. Restore the last known manifest and verify `/readyz`.
- **Independent backups:** back up the YAML manifest, `ui-state.json`, and overlay identity files
  independently. Never use a `cell state export` bundle to migrate an overlay identity.
- **Identity restoration:** stop the original process before restoring a persisted identity so two
  processes never share one node key. Keep `deadline.json` intact when restoring ephemeral state.
