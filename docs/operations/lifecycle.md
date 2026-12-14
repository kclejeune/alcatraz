# Lifecycle and State

Alcatraz separates **stopping a cell** (`Driver.Close`) from **removing its peer identity from the
overlay** (`Driver.Deregister`). Because a persistent cell cannot distinguish a routine restart
from an explicit teardown by `SIGTERM` alone, lifecycle mode determines what happens on each
event.

## Ephemeral vs. persistent cells

| Event | Ephemeral cell (`mode: ephemeral`) | Persistent cell (`mode: persistent`) |
| --- | --- | --- |
| `SIGTERM` / `SIGINT` | `Deregister()`, then `Close()` | `Close()` only (identity preserved) |
| TTL expiry | `Deregister()`, then `Close()` | Not applicable (`ttl` forbidden) |
| Explicit teardown | `Deregister()`, then `Close()` | Stop process, then `cell deregister` |

```mermaid
stateDiagram-v2
    [*] --> Running : Start cell
    Running --> Deregistering : SIGTERM or TTL (ephemeral)
    Deregistering --> Removed : Driver.Deregister() + Close()
    Running --> Stopped : SIGTERM (persistent)
    Stopped --> Running : Restart (identity kept)
    Stopped --> Removed : cell deregister / K8s finalizer
    Removed --> [*]
```

## Ephemeral TTLs

Ephemeral cells default to 24 hours. Override with `spec.lifecycle.ttl` (for example, `8h` or `24h`):

- On first startup, `cell` writes the computed expiry timestamp to `deadline.json` inside
  `--state-dir` so a crash or restart does not silently extend the TTL.
- Passing `--expires-at <RFC3339>` overrides the deadline (used by `warden` and `cell up`).
- When the deadline elapses, the runtime cancels the context, closes active TCP, UDP, TLS
  passthrough, and HTTP/gRPC sessions promptly, calls `Deregister()`, and exits cleanly.
- To extend an active or expired ephemeral cell's deadline, run `cell renew --state-dir <dir>
  --ttl <duration>` and restart the service.

```mermaid
stateDiagram-v2
    [*] --> Starting : Start ephemeral cell
    Starting --> Active : Write deadline.json
    Active --> Active : Restart (reuses deadline.json)
    Active --> Active : cell renew --ttl
    Active --> Expiring : Deadline elapsed
    Expiring --> Deregistered : Close sessions + Deregister()
    Deregistered --> [*]
```

## Persistent cell teardown

Because `SIGTERM` only calls `Close()` on persistent cells, decommissioning a persistent cell is
an explicit two-step operation:

1. Stop the running `cell` process so the state directory is unlocked.
2. Run `cell deregister --config <path> --state-dir <dir>` to load the persisted node key and log
   out of the overlay control plane.

On Kubernetes, `warden` attaches a finalizer to persistent `Cell` resources. When the `Cell` is
deleted, `warden` scales the Deployment down and runs a one-shot `Job` executing `cell deregister`
before removing the finalizer.

Drivers without a control-plane logout RPC (`wireguard` and `netbird`) report
`Caps.Deregister = false`; `cell deregister` logs a notice and exits cleanly so teardown workflows
remain uniform.

```mermaid
stateDiagram-v2
    state "State Unlocked" as Unlocked
    [*] --> Running : Persistent Cell active
    Running --> Stopping : Stop process / delete Cell
    Stopping --> Unlocked : Close() / scale to 0
    Unlocked --> Deregistering : cell deregister / finalizer Job
    Deregistering --> Removed : Logout (or no-op if unsupported)
    Removed --> [*] : Finalizer removed
```

## TLS certificate reload

| Change | How it takes effect |
| --- | --- |
| Routes, source policies, UI ACLs and enabled UI ceilings | SIGHUP or UI reload |
| File-backed route server certificate and key | File polling or explicit reload |
| Upstream client mTLS certificate and key | File polling |
| Client CA, upstream CA, auth input or systemd credential | Restart for a guaranteed refresh |
| Identity, role, cell enablement, lifecycle, default bind, health, metrics, telemetry, UI listener or auth | Restart |

The manifest is validated before certificate refresh. A certificate refresh failure after
a committed manifest is reported separately in the logs. Use the last known manifest
to recover, then verify readiness. Back up YAML, UI changes and identity independently.
Restore an identity only after stopping its original process. Keep the absolute deadline
when restoring ephemeral state. Never use the UI bundle to migrate an identity.

```mermaid
stateDiagram-v2
    [*] --> Loaded : Load server cert and key
    Loaded --> Reloading : File change (cert-manager)
    Loaded --> Reloading : SIGHUP signal
    Reloading --> Loaded : Swap store (conns stay open)
    Loaded --> Restarting : systemd credential update
    Restarting --> Loaded : Service restart
```
