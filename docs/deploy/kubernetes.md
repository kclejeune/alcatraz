# Kubernetes Deployment

Alcatraz provides a native Kubernetes integration built around the `alcatraz.kclj.io/v1alpha1`
`Cell` CustomResourceDefinition (CRD) and the `warden` controller.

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

The `ValidatingAdmissionPolicy` enforces key schema invariants at admission time (valid DNS-1123
names, non-empty `sources.cidrs`, no default WireGuard `0.0.0.0/0` routes, and valid lifecycle
TTL combinations) before `warden` reconciles the resource.

## 2. Deploy `warden`

Deploy the controller and its RBAC manifests via kustomize:

```sh
kubectl apply -k deploy/kubernetes/kustomize
```

To restrict `warden` to specific DMZ namespaces, pass `--namespaces=alcatraz-partner-ts,...` in
the `warden` Deployment arguments.

## 3. Create Secrets and apply a `Cell`

Create a dedicated namespace with `restricted` Pod Security enabled and store overlay credentials
and TLS keys as standard Kubernetes Secrets:

```sh
kubectl create namespace alcatraz-partner-ts
kubectl label namespace alcatraz-partner-ts \
  pod-security.kubernetes.io/enforce=restricted

kubectl -n alcatraz-partner-ts create secret generic partner-ts-authkey \
  --from-literal=authkey='tskey-auth-...'
```

Apply the `Cell` manifest:

```yaml
apiVersion: alcatraz.kclj.io/v1alpha1
kind: Cell
metadata:
  name: partner-ts
  namespace: alcatraz-partner-ts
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
        protocol: https
      upstream:
        host: api.tail1234.ts.net
        port: 443
      auth:
        inbound:
          mode: none
```

## What `warden` reconciles

For every `Cell`, `warden` creates and maintains:

- **`ServiceAccount`:** `automountServiceAccountToken: false`.
- **`Deployment`:** `runAsNonRoot: true`, UID `65532`, `readOnlyRootFilesystem: true`,
  `allowPrivilegeEscalation: false`, `capabilities.drop: ["ALL"]`, `seccompProfile.type:
  RuntimeDefault`, projected Secret volumes mounted read-only, and `--require-egress-filter`.
- **`Service`:** exposes declared route ports (TCP and UDP for `udp` or `http3: true` routes).
- **`NetworkPolicy`:** default-deny ingress except from `sources.cidrs` on declared route ports
  (and `health`/`metrics` CIDRs on their ports), plus egress blocking RFC 1918, CGNAT, and
  `169.254.0.0/16`.

## Persistent teardown and offline rendering

- When a persistent `Cell` is deleted, `warden`'s finalizer scales the Deployment to `0` and
  launches a one-shot `Job` running `cell deregister` against the cell's PVC before releasing the
  finalizer.
- For GitOps workflows that do not run a live controller, generate the exact same manifests
  offline:

  ```sh
  warden render --config ./cell.yaml --namespace alcatraz-partner-ts > manifests.yaml
  warden render --config ./cell.yaml --namespace alcatraz-partner-ts --deregister-job > teardown-job.yaml
  ```
