# Kubernetes Deployment

Deploy Alcatraz cells on Kubernetes using the `alcatraz.kclj.io/v1alpha1` `Cell`
CustomResourceDefinition (CRD) and the `warden` controller.

## Architecture

```mermaid
flowchart TB
    CR["Cell CRD (alcatraz.kclj.io/v1alpha1)"] --> VAP["ValidatingAdmissionPolicy"]
    VAP --> Warden["warden Controller (control plane only, 0 data traffic)"]
    Warden -->|"reconciles"| SA["ServiceAccount (automount: false)"]
    Warden -->|"reconciles"| Dep["Deployment (restricted Pod Security, UID 65532)"]
    Warden -->|"reconciles"| Svc["Service (declared route ports)"]
    Warden -->|"reconciles"| NP["NetworkPolicy (default-deny + egress filter)"]
    Warden -->|"on persistent delete"| Job["Finalizer Job (cell deregister)"]
```

_`warden` enforces admission and isolation primitives before pods start, carries no application
traffic, and runs a deregister `Job` before releasing the finalizer on persistent cells._

- **Namespace isolation:** place each untrusted overlay in its own dedicated namespace enforced
  with the Kubernetes `restricted` Pod Security Standard (`pod-security.kubernetes.io/enforce:
  restricted`). Any principal that can create pods in a namespace can mount that namespace's
  Secrets, so one namespace per cell limits blast radius.
- **CNI requirement:** use a CNI plugin that enforces `NetworkPolicy` (such as Cilium or Calico)
  and pair it with off-host firewall rules if the cluster shares a VPC with trusted workloads.

## 1. Install `warden`, the CRD, and admission policy

Choose **either** Helm or `kubectl`/Kustomize — do not mix both against the same cluster resources.

### Option A: Helm (unified chart)

Install the `cells.alcatraz.kclj.io` CRD, `ValidatingAdmissionPolicy`, `warden`, namespace-scoped
RBAC, and optional per-cell prerequisites in one release:

```sh
helm upgrade --install alcatraz deploy/kubernetes/helm/alcatraz \
  --set cells.partner-ts.namespace=alcatraz-cells \
  --set cells.partner-ts.persistent=true \
  --set cells.partner-ts.stateSize=1Gi
```

- **Image pinning (production):** `--image` defaults to the resolved controller image
  (`warden.image`). In production, set `warden.image.digest="sha256:..."` and
  `warden.requireImageDigest=true` (Helm fails at render time if the resolved cell image is not
  digest-pinned).
- **Namespace ownership:** Helm annotates watched namespaces and per-cell PVCs with
  `helm.sh/resource-policy: keep` so uninstalling or shrinking `warden.namespaces` never deletes
  persistent identity state. To manage watched namespaces outside Helm, set
  `warden.createWatchedNamespaces=false`.
- **Multi-team / split releases:** to manage per-cell prerequisites separately from `warden`,
  deploy the cell release with `--skip-crds --set warden.enabled=false --set admissionPolicy.enabled=false`
  and set `warden.createWatchedNamespaces=false` on the controller release if the cell release
  creates that dedicated namespace.

### Option B: `kubectl` and Kustomize

Apply the `cells.alcatraz.kclj.io` CRD and `ValidatingAdmissionPolicy`:

```sh
kubectl apply -f deploy/kubernetes/crd/alcatraz.kclj.io_cells.yaml
kubectl apply -f deploy/kubernetes/admission/validating-admission-policy.yaml
```

The admission policy checks driver choice, isolation, route presence, WireGuard prefix bounds,
and CrowdSec availability. `warden` runs the same semantic checks as the CLI.

Then deploy the controller and its RBAC manifests via kustomize:

```sh
kubectl apply -k deploy/kubernetes/kustomize
```

- **Watched namespaces:** the supplied `Role`, `RoleBinding`, and controller watch
  `alcatraz-cells`. To add another namespace, provision its `Role` and `RoleBinding` and include
  it in `--namespaces`.
- **Image pinning (production):** kustomize and `warden run --image` default to the unified
  image `ghcr.io/kclejeune/alcatraz:v0.1.0` (serving both `warden` and `cell`). In production,
  pin both the controller image and `--image` to an immutable `@sha256:` digest and pass
  `--require-image-digest`.
- **Local testing:** build and load the image into the cluster, then override both the controller
  image and `--image` with the local tag.

## 2. Create Secrets and apply a `Cell`

Both install paths create `alcatraz-cells` with restricted Pod Security by default. Store overlay
credentials and TLS keys as standard Kubernetes Secrets in that namespace.

```sh
kubectl -n alcatraz-cells create secret generic partner-ts-authkey \
  --from-literal=authkey='tskey-auth-...'
```

Apply the `Cell` manifest:

```yaml
apiVersion: alcatraz.kclj.io/v1alpha1
kind: Cell
metadata:
  name: partner-ts
  namespace: alcatraz-cells
spec:
  health:
    port: 8081
    sources:
      cidrs: [10.244.0.0/16]
  overlay:
    driver: tailscale
    credentialsRef:
      name: partner-ts-authkey
      key: authkey
    tailscale:
      hostname: k8s-partner-proxy
  lifecycle:
    mode: ephemeral
    ttl: 8h
  sources:
    cidrs: [10.244.0.0/16]
  routes:
    - name: api
      listen:
        port: 8443
        protocol: tcp
      upstream:
        host: api.tail1234.ts.net
        port: 443
      auth:
        inbound:
          mode: none
```

Verify reconciliation status and conditions:

```sh
kubectl -n alcatraz-cells get cell partner-ts -o yaml
```

Confirm `Ready=True` once the Deployment starts and kubelet health probes succeed.

## Reconciled resources

For every `Cell`, `warden` creates and maintains:

- **`ServiceAccount`:** `automountServiceAccountToken: false`.
- **`Deployment`:** `runAsNonRoot: true`, UID `65532`, `readOnlyRootFilesystem: true`,
  `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, `seccompProfile.type:
  RuntimeDefault`, projected Secret volumes mounted read-only (including `spec.oidcClients`
  references; restart the pod after rotating projected secrets), and a writable state mount.
- **`Service` (data plane and Admin UI):** exposes declared route ports (TCP and UDP for `udp` or
  `http3: true` routes) on `alcatraz-<cell>`, and exposes the Admin UI on a separate
  `alcui-<cell>` Service defaulting to `ClusterIP` (governed independently by `spec.ui.exposure`).
  Names longer than 63 characters use a role-specific prefix and a hash of the `Cell` name.
  `warden` verifies management labels and the `Cell` UID before modifying Services (existing data
  Services with matching `warden` labels acquire a UID on reconciliation).
- **Upgrading preview UI Services:** if upgrading from earlier previews that created
  `alcatraz-<cell>-ui`, point UI ingress and DNS at `alcui-<cell>` and verify ownership before
  retiring the old Service.
- **`NetworkPolicy`:** default-deny ingress except from `sources.cidrs` on declared route ports
  (and `health`/`metrics` CIDRs on their ports), plus egress blocking RFC 1918, CGNAT, and
  `169.254.0.0/16`.
- **Status conditions:** configure `spec.health` and allow the kubelet probe source CIDR so
  `warden` can report `Ready=True`; without a health endpoint, an available `Deployment` reports
  `Unverified` and `Ready` stays `False`. `warden` waits for observed scale-down before reporting
  `Disabled` or `Expired`. Inspect `status.conditions[].message` for reconciliation errors and
  recovery steps.

## Lifecycle and offline rendering

### Persistent storage and teardown

Persistent cells expect a writable `ReadWriteOnce` PVC named `alcatraz-<cell>-state` in the cell's
namespace (created by the unified Helm chart when `cells.<name>.persistent=true`, or manually if
using Kustomize). Delete persistent `Cell` resources **before** uninstalling `warden` so finalizer
deregistration Jobs can run; Helm retains watched namespaces and PVCs on uninstall
(`helm.sh/resource-policy: keep`), and deleting a namespace removes claims inside it.

- **PVC mounting:** `warden` mounts the claim at `/var/lib/alcatraz` with `fsGroup: 65532`. Retain
  the PVC through deregistration, dispose of it separately, and never mount an active identity
  into two running cells.
- **Finalizer teardown:** deleting a persistent `Cell` scales the `Deployment` to `0`, waits for
  pods to terminate, runs a one-shot `Job` executing `cell deregister` against the PVC, records
  the completed `Job` against the `Cell` UID, and removes the finalizer.
- **Failed delete recovery:** inspect the `Degraded` condition and `Job` logs, fix missing inputs,
  and delete only the failed deregister `Job` (keeping the finalizer intact) so `warden` retries.

### Ephemeral renewal

To extend a live ephemeral `Cell`, set the `alcatraz.kclj.io/renew-until` annotation to an
absolute RFC3339 deadline, then confirm `status.expiresAt` and the new `Ready` generation. Remove
the annotation when switching back to persistent mode.

### Offline rendering

For GitOps workflows that do not run a live controller, render the same manifests offline.
Ephemeral cells require an absolute `--expires-at` deadline so pod replacement cannot reset the
TTL:

```sh
warden render --config ./cell.yaml --namespace alcatraz-cells --expires-at "$DEADLINE" > manifests.yaml
warden render --config ./persistent.yaml --namespace alcatraz-cells --deregister-job > teardown-job.yaml
```
