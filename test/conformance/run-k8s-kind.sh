#!/usr/bin/env bash
set -euo pipefail

# End-to-end Kubernetes conformance test using kind.
# Verifies:
#   1. CRD (cells.alcatraz.kclj.io) and ValidatingAdmissionPolicy install cleanly
#   2. Admission policy rejects invalid Cells (e.g. WireGuard 0.0.0.0/0 route)
#   3. Live warden controller reconciles hardened ServiceAccount, Deployment,
#      Service, and NetworkPolicy for a valid Cell resource.

CLUSTER_NAME="${KIND_CLUSTER_NAME:-alcatraz-ci}"
CELL_IMAGE="${CELL_IMAGE:-alcatraz-cell:ci}"
WARDEN_IMAGE="${WARDEN_IMAGE:-alcatraz-warden:ci}"

cleanup() {
  kind delete cluster --name "$CLUSTER_NAME" >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "==> Building cell and warden images"
docker build -t "$CELL_IMAGE" .
docker build -f Dockerfile.warden -t "$WARDEN_IMAGE" .

echo "==> Creating kind cluster: $CLUSTER_NAME"
kind delete cluster --name "$CLUSTER_NAME" >/dev/null 2>&1 || true
kind create cluster --name "$CLUSTER_NAME" --wait 90s

echo "==> Loading images into kind"
kind load docker-image "$CELL_IMAGE" --name "$CLUSTER_NAME"
kind load docker-image "$WARDEN_IMAGE" --name "$CLUSTER_NAME"

echo "==> Installing CRD, ValidatingAdmissionPolicy, and warden"
kubectl apply -f deploy/kubernetes/crd/alcatraz.kclj.io_cells.yaml
kubectl apply -f deploy/kubernetes/admission/validating-admission-policy.yaml
kubectl apply -k deploy/kubernetes/kustomize
kubectl -n alcatraz-system set image deployment/alcatraz-warden warden="$WARDEN_IMAGE"
kubectl -n alcatraz-system patch deployment/alcatraz-warden --type=json -p='[
  {"op":"replace","path":"/spec/template/spec/containers/0/imagePullPolicy","value":"Never"},
  {"op":"add","path":"/spec/template/spec/containers/0/args/-","value":"--image='"$CELL_IMAGE"'"}
]'
kubectl -n alcatraz-system rollout status deployment/alcatraz-warden --timeout=90s

echo "==> Creating restricted cell namespace"
kubectl create namespace alcatraz-cells --dry-run=client -o yaml | kubectl apply -f -
kubectl label namespace alcatraz-cells pod-security.kubernetes.io/enforce=restricted
kubectl -n alcatraz-cells create secret generic wg-key --from-literal=privateKey='cGxhY2Vob2xkZXIta2V5'

echo "==> Verifying ValidatingAdmissionPolicy rejects default-route WireGuard Cell"
if kubectl apply -f - <<'EOF'
apiVersion: alcatraz.kclj.io/v1alpha1
kind: Cell
metadata:
  name: bad-wg
  namespace: alcatraz-cells
spec:
  overlay:
    driver: wireguard
    credentialsRef: { name: wg-key, key: privateKey }
    wireguard:
      privateKeyRef: { name: wg-key, key: privateKey }
      address: 10.44.0.2/24
      peers:
        - publicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
          allowedIPs: ["0.0.0.0/0"]
  lifecycle: { mode: ephemeral, ttl: 1h }
  sources: { cidrs: ["10.244.0.0/16"] }
  routes:
    - name: app
      listen: { port: 8080, protocol: tcp }
      upstream: { host: 10.44.0.7, port: 80 }
      auth: { inbound: { mode: none } }
EOF
then
  echo "ERROR: ValidatingAdmissionPolicy should have rejected 0.0.0.0/0 allowedIPs" >&2
  exit 1
fi
echo "OK: invalid Cell rejected by admission policy"

echo "==> Applying valid Cell resource"
kubectl apply -f - <<'EOF'
apiVersion: alcatraz.kclj.io/v1alpha1
kind: Cell
metadata:
  name: good-wg
  namespace: alcatraz-cells
spec:
  enabled: true
  health: { port: 8081, sources: { cidrs: ["10.244.0.0/16"] } }
  overlay:
    driver: wireguard
    credentialsRef: { name: wg-key, key: privateKey }
    wireguard:
      privateKeyRef: { name: wg-key, key: privateKey }
      address: 10.44.0.2/24
      peers:
        - publicKey: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
          allowedIPs: ["10.44.0.0/24"]
      hosts: { app.lab: 10.44.0.7 }
  lifecycle: { mode: ephemeral, ttl: 1h }
  sources: { cidrs: ["10.244.0.0/16"] }
  routes:
    - name: app
      listen: { port: 8080, protocol: tcp }
      upstream: { host: app.lab, port: 80 }
      auth: { inbound: { mode: none } }
EOF

echo "==> Waiting for warden reconciliation"
for _ in $(seq 1 30); do
  if kubectl -n alcatraz-cells get deployment alcatraz-good-wg >/dev/null 2>&1 &&
     kubectl -n alcatraz-cells get service alcatraz-good-wg >/dev/null 2>&1 &&
     kubectl -n alcatraz-cells get networkpolicy alcatraz-good-wg-isolation >/dev/null 2>&1; then
    break
  fi
  sleep 2
done

kubectl -n alcatraz-cells get serviceaccount alcatraz-good-wg -o jsonpath='{.automountServiceAccountToken}' | grep -qx 'false'
kubectl -n alcatraz-cells get deployment alcatraz-good-wg -o jsonpath='{.spec.template.spec.containers[0].securityContext.readOnlyRootFilesystem}' | grep -qx 'true'
kubectl -n alcatraz-cells get networkpolicy alcatraz-good-wg-isolation >/dev/null

echo "==> Kubernetes kind conformance passed!"
