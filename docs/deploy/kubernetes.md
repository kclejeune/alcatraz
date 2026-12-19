# Kubernetes Deployment

Deploy Alcatraz cells on Kubernetes using the `alcatraz.kclj.io/v1alpha1` `Cell`
CustomResourceDefinition (CRD) and the `warden` controller.

Configure `spec.health` and allow the kubelet probe source CIDR so `warden` can report a runtime
`Ready` condition. Without a health endpoint, an available `Deployment` reports `Unverified` and
`Ready` stays `False`. `warden` waits for observed scale-down before reporting `Disabled` or
`Expired`. Check `status.conditions[].message` for reconciliation errors and recovery steps.

## Architecture

```mermaid
flowchart TB
    CR["Cell CRD (alcatraz.kclj.io/v1alpha1)"] --> VAP["ValidatingAdmissionPolicy"]
    VAP --> Warden["warden Controller (control plane only, 0 data traffic)"]
    Warden -->|"reconciles"| SA["ServiceAccount (automount: false)"]
    Warden -->|"reconciles"| Dep["Deployment (restricted PSS, UID 65532)"]
    Warden -->|"reconciles"| Svc["Service (declared route ports)"]
    Warden -->|"reconciles"| NP["NetworkPolicy (default-deny + egress filter)"]
    Warden -->|"on persistent delete"| Job["Finalizer Job (cell deregister)"]
```

*`warden` enforces admission and isolation primitives before pods start, carries no application
traffic, and runs a deregister `Job` before releasing the finalizer on persistent cells.*

- **`warden`** watches `Cell` resources and reconciles a hardened `ServiceAccount`, `Deployment`,
  `Service`, and default-deny `NetworkPolicy` per cell. `warden` carries no data-plane traffic.
- **Namespace isolation:** place each untrusted overlay in its own dedicated namespace enforced
  with the Kubernetes `restricted` Pod Security Standard (`pod-security.kubernetes.io/enforce:
  restricted`). Any principal that can create pods in a namespace can mount that namespace's
  Secrets, so one namespace per cell limits blast radius.
- **CNI requirement:** use a CNI plugin that enforces `NetworkPolicy` (such as Cilium or Calico)
  and pair it with off-host firewall rules if the cluster shares a VPC with trusted workloads.

## 1. Install the CRD and admission policy

Apply the `cells.alcatraz.kclj.io` CRD and `ValidatingAdmissionPolicy`:

```sh
kubectl apply -f deploy/kubernetes/crd/alcatraz.kclj.io_cells.yaml
kubectl apply -f deploy/kubernetes/admission/validating-admission-policy.yaml
```

The admission policy checks driver choice, isolation, route presence, WireGuard prefix bounds
and CrowdSec availability. Warden applies the same semantic checks as the CLI.

## 2. Deploy `warden`

Deploy the controller and its RBAC manifests via kustomize:

```sh
kubectl apply -k deploy/kubernetes/kustomize
```

The supplied Role, RoleBinding and controller watch `alcatraz-cells`. This example uses that
namespace for one cell. For another namespace, provision its Role and RoleBinding and add it
to `--namespaces`. Before release, build and load both images into the cluster and override
the controller image and `--image` with the corresponding local tags.

## 3. Create Secrets and apply a `Cell`

Kustomize creates `alcatraz-cells` with restricted Pod Security. Store overlay credentials
and TLS keys as standard Kubernetes Secrets in that namespace.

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

## Reconciled resources

For every `Cell`, `warden` creates and maintains:

- **`ServiceAccount`:** `automountServiceAccountToken: false`.
- **`Deployment`:** `runAsNonRoot: true`, UID `65532`, `readOnlyRootFilesystem: true`,
  `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, `seccompProfile.type:
  RuntimeDefault`, projected Secret volumes mounted read-only, and a writable state mount.
- **`Service`** exposes declared route ports (TCP and UDP for `udp` or `http3: true` routes).
  The data Service uses `alcatraz-<cell>`. The Admin UI gets a separate `alcui-<cell>` Service
  that defaults to `ClusterIP`. Configure publication independently through `spec.ui.exposure`.
  Names exceeding 63 characters use a role-specific prefix and a hash of the Cell name.
  During upgrades, point UI ingress and DNS at the dedicated Service. If an earlier preview
  created `alcatraz-<cell>-ui`, verify ownership before retiring it because that name can
  belong to another Cell. Warden checks management labels and the Cell UID before modifying
  Services. Existing data Services with matching warden labels acquire a UID on reconciliation.
  The `spec.oidcClients` secret references are projected into the Cell pod. Restart it after
  credential rotation. Use `--require-image-digest` with a complete SHA-256 image digest.
- **`NetworkPolicy`:** default-deny ingress except from `sources.cidrs` on declared route ports
  (and `health`/`metrics` CIDRs on their ports), plus egress blocking RFC 1918, CGNAT, and
  `169.254.0.0/16`.

## Persistent teardown and offline rendering

For persistent cells, create a writable ReadWriteOnce PVC named `alcatraz-<cell>-state`
before submitting the Cell. The per-cell prerequisites chart can create it with
`cell.persistent=true`. Use the existing namespace from step 2. For example, before
applying a persistent `partner-ts` Cell, run

```sh
helm upgrade --install partner-ts deploy/kubernetes/helm/alcatraz-cell \
  --set cell.name=partner-ts --set cell.namespace=alcatraz-cells \
  --set cell.persistent=true --set cell.stateSize=1Gi
```

Only set `cell.createNamespace=true` for a new dedicated namespace. Configure Warden's
watch and RBAC for it as described in step 2. Helm retains both the optional namespace
and the PVC on uninstall. Deleting a namespace also deletes claims inside it.

Warden mounts the claim at
`/var/lib/alcatraz` with fsGroup 65532. Retain it through deregistration and dispose
of it separately. Never mount an active identity into two running cells.

For a failed delete, read the Degraded condition and Job logs, correct missing inputs,
then remove only the failed deregister Job so Warden retries. A successful Job is recorded
against the Cell UID before cleanup. Keep the finalizer in place.

For live ephemeral renewal set the `alcatraz.kclj.io/renew-until` annotation to an absolute
RFC3339 deadline. Confirm `status.expiresAt` and the new Ready generation. Remove the
annotation when switching back to persistent mode. An offline render requires an absolute
deadline so replacing a pod cannot restart the TTL.


- When a persistent `Cell` is deleted, `warden`'s finalizer scales the Deployment to `0` and
  launches a one-shot `Job` running `cell deregister` against the cell's PVC before releasing the
  finalizer.
- For GitOps workflows that do not run a live controller, generate the exact same manifests
  offline:

  ```sh
  warden render --config ./cell.yaml --namespace alcatraz-cells --expires-at "$DEADLINE" > manifests.yaml
  warden render --config ./persistent.yaml --namespace alcatraz-cells --deregister-job > teardown-job.yaml
  ```
