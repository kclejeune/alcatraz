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

fixture=$(mktemp -d)
cleanup() {
  if [[ -n ${forward_pid:-} ]]; then kill "$forward_pid" 2>/dev/null || true; fi
  if [[ -n ${peer_pid:-} ]]; then kill "$peer_pid" 2>/dev/null || true; fi
  rm -rf -- "$fixture"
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
kubectl wait --for=condition=Established crd/cells.alcatraz.kclj.io --timeout=60s
kubectl apply -f deploy/kubernetes/admission/validating-admission-policy.yaml
kubectl apply -k deploy/kubernetes/kustomize
kubectl -n alcatraz-system set image deployment/alcatraz-warden warden="$WARDEN_IMAGE"
kubectl -n alcatraz-system patch deployment/alcatraz-warden --type=json -p='[
  {"op":"add","path":"/spec/template/spec/containers/0/imagePullPolicy","value":"Never"},
  {"op":"add","path":"/spec/template/spec/containers/0/args/-","value":"--image='"$CELL_IMAGE"'"}
]'
kubectl -n alcatraz-system rollout status deployment/alcatraz-warden --timeout=90s

echo "==> Creating restricted cell namespace"
kubectl create namespace alcatraz-cells --dry-run=client -o yaml | kubectl apply -f -
kubectl label --overwrite namespace alcatraz-cells pod-security.kubernetes.io/enforce=restricted
go build -o "$fixture/peer" ./test/conformance/kindpeer
"$fixture/peer" "$fixture" &
peer_pid=$!
for _ in $(seq 1 30); do
  [[ -s "$fixture/peer.pub" ]] && break
  kill -0 "$peer_pid"
  sleep 1
done
peer_public=$(cat "$fixture/peer.pub")
gateway=$(docker network inspect kind --format '{{range .IPAM.Config}}{{println .Gateway}}{{end}}' |
  awk '/^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/ && !found {print; found=1}')
if [[ -z "$gateway" ]]; then
  echo "The kind HTTP fixture requires an IPv4 Docker gateway" >&2
  exit 1
fi
kubectl -n alcatraz-cells create secret generic wg-key --from-file=privateKey="$fixture/privateKey"

echo "==> Verifying ValidatingAdmissionPolicy rejects default-route WireGuard Cell"
if admission_result=$(kubectl apply --dry-run=server -f - 2>&1 <<'EOF'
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
      addresses: [10.44.0.2/24]
      peers:
        - publicKey: "oD+gH+NqciRPcLuUt7v5VEeJHKUXlrwcW3t/mFjPAxM="
          allowedIPs: ["0.0.0.0/0"]
  lifecycle: { mode: ephemeral, ttl: 1h }
  sources: { cidrs: ["10.244.0.0/16"] }
  routes:
    - name: app
      listen: { port: 8080, protocol: tcp }
      upstream: { host: 10.44.0.7, port: 80 }
      auth: { inbound: { mode: none } }
EOF
); then
  echo "ERROR: ValidatingAdmissionPolicy should have rejected 0.0.0.0/0 allowedIPs" >&2
  exit 1
fi
echo "$admission_result"
grep -Fq "WireGuard peer allowedIPs must not contain default" <<<"$admission_result"
echo "OK: invalid Cell rejected by admission policy"

echo "==> Applying valid Cell resource"
kubectl apply -f - <<EOF
apiVersion: alcatraz.kclj.io/v1alpha1
kind: Cell
metadata:
  name: good-wg
  namespace: alcatraz-cells
spec:
  enabled: true
  health: { port: 8081, sources: { cidrs: ["10.244.0.0/16","127.0.0.1/32"] } }
  overlay:
    driver: wireguard
    credentialsRef: { name: wg-key, key: privateKey }
    wireguard:
      addresses: [10.44.0.2/24]
      peers:
        - publicKey: "$peer_public"
          endpoint: "${gateway}:51829"
          allowedIPs: ["10.44.0.0/24"]
      hosts: { app.lab: 10.44.0.7 }
  lifecycle: { mode: ephemeral, ttl: 1h }
  sources: { cidrs: ["10.244.0.0/16","127.0.0.1/32"] }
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

kubectl -n alcatraz-cells rollout status deployment/alcatraz-good-wg --timeout=150s
kubectl -n alcatraz-cells wait cell/good-wg --for=condition=Ready --timeout=120s
kubectl -n alcatraz-cells port-forward service/alcatraz-good-wg 18080:8080 &
forward_pid=$!
curl --fail --silent --show-error --max-time 8 --retry 6 --retry-all-errors \
  http://127.0.0.1:18080/ | grep -Fx 'alcatraz-kind-ok'
kill "$forward_pid"
unset forward_pid
kubectl -n alcatraz-cells patch cell good-wg --type=merge -p '{"spec":{"enabled":false}}'
kubectl -n alcatraz-cells wait cell/good-wg --for=condition=Disabled --timeout=120s
kubectl -n alcatraz-cells delete cell good-wg --timeout=180s
kubectl -n alcatraz-cells wait --for=delete deployment/alcatraz-good-wg --timeout=90s
echo "==> Kubernetes kind lifecycle passed!"
