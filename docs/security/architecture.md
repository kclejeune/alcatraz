# System Architecture

Alcatraz separates the data plane (`cell`) from Kubernetes orchestration (`warden`). Each
untrusted overlay runs in its own isolated `cell` process with dedicated credentials, state
directory, and userspace network stack.

## Process boundaries

| Binary   | Responsibility                                                                                                                       | Network plane                                | Privileges                                                                             |
| -------- | ------------------------------------------------------------------------------------------------------------------------------------ | -------------------------------------------- | -------------------------------------------------------------------------------------- |
| `cell`   | Joins one overlay in userspace, enforces source/auth/rate policies, proxies declared routes, serves optional Admin UI and `/metrics` | Data plane (one overlay per process)         | Non-root (`65532`), `cap_drop: ALL`, read-only rootfs, no TUN                          |
| `warden` | Reconciles `alcatraz.kclj.io/v1alpha1` `Cell` CRDs into isolated Kubernetes workloads, `NetworkPolicy`, and teardown Jobs            | Control plane only (zero data-plane traffic) | Namespace-scoped `Role` (`alcatraz-cells`), zero cluster-wide workload or Secret verbs |

## `cell` internal architecture

```mermaid
flowchart TD
    CFG["Cell YAML + FileResolver (symlink-confined)"] --> RUN["runner.Run"]
    TTL["Ephemeral TTL Context"] --> RUN
    RUN --> DRV["Overlay Driver (Tailscale / WireGuard / NetBird)"]
    RUN --> RM["routeManager (incremental per-group reconcile)"]
    DRV -->|"userspace netstack Dial / Listen + WhoIs"| RM
    RM --> L7["L7 Proxy (HostPathMux, TLS/ACME, Auth, RateLimit)"]
    RM --> L4["L4 Proxy (TCP, UDP, SNIMux TLS-Passthrough)"]
    UI["Admin UI + ACL Ceiling (optional)"] -->|"stage, validate, apply"| RM
    L7 --> OBS["Audit JSON + /metrics + OTLP"]
    L4 --> OBS
```

_`runner.Run` binds the ephemeral TTL context, initializes the overlay driver, and delegates
listener lifecycle to `routeManager`, which isolates route mutations per `(bindAddr, port,
protocol)` group._

| Package                          | Responsibility                                                                                                                                                                                                                           |
| -------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `internal/cell/runner.go`        | Bounds driver startup and runtime with the ephemeral TTL context, reconciles initial routes before opening the Admin UI, and coordinates `Deregister()` vs. `Close()` on exit.                                                           |
| `internal/cell/route_manager.go` | Groups routes by `(bindAddr, port, protocol)` with deterministic fingerprints. Candidate validation never touches live listeners; mutations restart only changed groups and roll back on failure.                                        |
| `internal/proxy/`                | Implements TCP, UDP, post-quantum (PQ) multi-record SNI passthrough (`SNIMux`), and L7 HTTP/HTTPS/HTTP3/gRPC (`HostPathMux`, `stripPathPrefix`, certmagic ACME, per-IP rate limiting).                                                   |
| `internal/auth/`                 | Enforces inbound auth (`none`, `token`, `trustedHeader`, `jwt`, SAN-only `mtls`, `oidc`, `password`, `basic`, `overlayIdentity`), strips inbound/session credentials, and applies upstream `injectHeader`, `mtls`, or `forwardIdentity`. |
| `internal/driver/`               | Wraps Tailscale, WireGuard, and NetBird in userspace netstack with fail-closed prefix-checked dialing (`driver.Dialer`) and optional `OverlayListener` (`Listen` + `WhoIs`).                                                             |
| `internal/secrets/`              | Reads projected secrets (`<name>/<key>`, `<name>.<key>`, `<name>`) with `EvalSymlinks` containment inside `--secrets-dir`.                                                                                                               |
| `internal/ui/`                   | Serves the embedded SvelteKit UI behind the declarative `spec.ui.mode` ceiling and user/group ACLs. Dynamic routes cannot reference cell-mounted secrets, `forwardIdentity`, remote JWT JWKS, or ACME settings.                          |

## `warden` Kubernetes control plane

`warden` translates each `Cell` custom resource into hardened, namespace-scoped Kubernetes
resources without touching data-plane packets:

```mermaid
flowchart TD
    CR["Cell Custom Resource (alcatraz.kclj.io/v1alpha1)"] --> VAP["CRD Schema + ValidatingAdmissionPolicy"]
    VAP --> W["warden Controller (namespace-scoped Role)"]
    W -->|"1. persist initial expiresAt"| ST["Cell Status"]
    W -->|"2. apply before workload"| NP["NetworkPolicy + ConfigMap + SA + Service"]
    W -->|"3. spec-hash rollout"| DEP["Cell Deployment (restricted Pod Security, /tmp emptyDir)"]
    W -->|"4. teardown: scale 0, wait for pods"| JOB["Deregister Job (persistent cells)"]
    JOB -->|"Complete=True"| FIN["Cleanup resources, remove finalizer"]
```

_`warden` creates network and identity isolation before creating pods and holds the finalizer
until a persistent cell's deregister `Job` finishes._

Reconciliation invariants:

- **Isolation before pods:** `NetworkPolicy`, `ConfigMap`, `ServiceAccount`, and `Service` are
  applied before the `Deployment`.
- **Deterministic rollouts:** `alcatraz.kclj.io/spec-hash` hashes only `cell.Spec` (never
  `Status`), triggering a `Recreate` rollout only on real configuration changes.
- **Safe teardown:** deletion scales the `Deployment` to `0`, waits for `observedGeneration` and
  all non-deregister pods to terminate, runs the persistent deregister `Job` under the same
  `NetworkPolicy`, and releases the finalizer only when `Complete=True`.

## Four-layer isolation model

Each outer layer contains a failure of the layers inside it. Layer 4 (off-host stateful firewall)
remains mandatory because a compromised host kernel can bypass Layers 1 through 3.

| Layer                   | Threat mitigated                                                 | Enforcement                                                                                                                           |
| ----------------------- | ---------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------- |
| **1. Process**          | Overlay routing injection, host DNS leaks, SSRF                  | Userspace netstack only; no TUN; `Driver.Resolve` + `Driver.Prefixes()` check; no SOCKS/`CONNECT`.                                    |
| **2. Host / Pod**       | Filesystem tampering, privilege escalation, local lateral egress | Non-root UID, `cap_drop: ALL`, `readOnlyRootFilesystem` + `/tmp` tmpfs/emptyDir, `NetworkPolicy` or `nftables` (`forward` + `input`). |
| **3. Between overlays** | Cross-overlay pivoting                                           | One OS process, state dir, credential set, and bridge/namespace per overlay.                                                          |
| **4. Off-host DMZ**     | Compromised cell host pivoting into trusted LAN/VPC              | External stateful firewall allowing `Trusted -> DMZ` on declared ports and blocking `DMZ -> Trusted`.                                 |

See [Networking Architecture](networking.md) for packet paths, shared-port multiplexing, and edge
proxy placement, and the [Threat Model](../THREAT-MODEL.md) for attack scenarios and residual
risks.
