#!/usr/bin/env bash
set -euo pipefail

# End-to-end Kubernetes conformance test using kind.
# Verifies:
#   1. CRD (cells.alcatraz.kclj.io) and ValidatingAdmissionPolicy install cleanly
#   2. Admission policy rejects invalid Cells (e.g. WireGuard 0.0.0.0/0 route)
#   3. Live warden controller reconciles hardened ServiceAccount, Deployment,
#      Service, and NetworkPolicy for a valid Cell resource.

CLUSTER_NAME="${KIND_CLUSTER_NAME:-alcatraz-ci}"
ALCATRAZ_IMAGE="${ALCATRAZ_IMAGE:-alcatraz:ci}"

fixture=$(mktemp -d)
cleanup() {
  local rc=$?
  if [[ "$rc" -ne 0 ]]; then
    kubectl -n alcatraz-cells logs deployment/alcatraz-good-wg --tail=50 >&2 2>/dev/null || true
    kubectl -n kind-peer logs pod/kindpeer --tail=50 >&2 2>/dev/null || true
  fi
  if [[ -n ${forward_pid:-} ]]; then kill "$forward_pid" 2>/dev/null || true; fi
  rm -rf -- "$fixture"
  kind delete cluster --name "$CLUSTER_NAME" >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "==> Building alcatraz image"
docker build -t "$ALCATRAZ_IMAGE" .

echo "==> Creating kind cluster: $CLUSTER_NAME"
kind delete cluster --name "$CLUSTER_NAME" >/dev/null 2>&1 || true
kind create cluster --name "$CLUSTER_NAME" --wait 90s

echo "==> Loading image into kind"
kind load docker-image "$ALCATRAZ_IMAGE" --name "$CLUSTER_NAME"

echo "==> Installing CRD, ValidatingAdmissionPolicy, and warden"
kubectl apply -f deploy/kubernetes/crd/alcatraz.kclj.io_cells.yaml
kubectl wait --for=condition=Established crd/cells.alcatraz.kclj.io --timeout=60s
kubectl apply -f deploy/kubernetes/admission/validating-admission-policy.yaml
kubectl apply -k deploy/kubernetes/kustomize
kubectl -n alcatraz-system set image deployment/alcatraz-warden warden="$ALCATRAZ_IMAGE"
kubectl -n alcatraz-system patch deployment/alcatraz-warden --type=json -p='[
  {"op":"add","path":"/spec/template/spec/containers/0/imagePullPolicy","value":"Never"},
  {"op":"add","path":"/spec/template/spec/containers/0/args/-","value":"--image='"$ALCATRAZ_IMAGE"'"}
]'
kubectl -n alcatraz-system rollout status deployment/alcatraz-warden --timeout=90s

echo "==> Creating restricted cell namespace"
kubectl create namespace alcatraz-cells --dry-run=client -o yaml | kubectl apply -f -
kubectl label --overwrite namespace alcatraz-cells pod-security.kubernetes.io/enforce=restricted
echo "==> Building kindpeer pod fixture"
CGO_ENABLED=0 go build -o "$fixture/peer" ./test/conformance/kindpeer
cat > "$fixture/Dockerfile" <<'DOCKEREOF'
FROM alpine:3.21
COPY peer /usr/local/bin/kindpeer
ENTRYPOINT ["/usr/local/bin/kindpeer", "/tmp"]
DOCKEREOF
docker build -t kindpeer:ci "$fixture"
kind load docker-image kindpeer:ci --name "$CLUSTER_NAME"
kubectl create namespace kind-peer --dry-run=client -o yaml | kubectl apply -f -
kubectl -n kind-peer run kindpeer --image=kindpeer:ci --image-pull-policy=Never --restart=Never
kubectl -n kind-peer wait --for=condition=Ready pod/kindpeer --timeout=60s
for _ in $(seq 1 30); do
  if kubectl -n kind-peer exec kindpeer -- test -s /tmp/peer.pub 2>/dev/null; then
    break
  fi
  sleep 1
done
peer_public=$(kubectl -n kind-peer exec kindpeer -- cat /tmp/peer.pub)
kubectl -n kind-peer exec kindpeer -- cat /tmp/privateKey > "$fixture/privateKey"
peer_ip=$(kubectl -n kind-peer get pod kindpeer -o jsonpath='{.status.podIP}')
if [[ -z "$peer_ip" ]]; then
  echo "The kindpeer pod has no IPv4 Pod IP" >&2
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

echo "==> Checking optional UI fields and named OIDC admission"
oidc_fixture() {
  cat <<EOF
apiVersion: alcatraz.kclj.io/v1alpha1
kind: Cell
metadata: { name: oidc-dry-run, namespace: alcatraz-cells }
spec:
  overlay: { driver: tailscale, credentialsRef: { name: test } }
  sources: { cidrs: ["10.0.0.0/8"] }
  ui: { mode: routes, exposure: {}, sources: {} }
  telemetry: { otlp: { endpoint: "localhost:4317" } }
  oidcClients:
    corp:
      issuer: https://idp.example.com
      clientID: test
      clientSecretRef: { name: client }
      cookieSecretRef: { name: cookie }
      redirectURL: https://app.example.com/cb
  routes:
    - name: app
      listen: { port: 8080, protocol: http }
      upstream: { host: app.example.com, port: 80 }
      auth: { inbound: { mode: oidc, oidc: { $1 } } }
EOF
}
oidc_fixture 'clientRef: corp' | kubectl apply --dry-run=server -f -
for invalid in 'clientRef: missing' 'clientRef: corp, clientID: mixed' 'issuer: https://incomplete.example'; do
  if oidc_fixture "$invalid" | kubectl apply --dry-run=server -f -; then
    echo "Invalid OIDC configuration admitted: $invalid" >&2
    exit 1
  fi
done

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
          endpoint: "${peer_ip}:51829"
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

# kindest/node v1.35 enforces NetworkPolicies, so alcatraz-good-wg-isolation blocks the private
# pod CIDR of our local kindpeer fixture. Apply a test-only additive NetworkPolicy permitting only
# WireGuard UDP to the fixture pod IP.
kubectl apply -f - <<EOF
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: allow-kindpeer-egress
  namespace: alcatraz-cells
spec:
  podSelector:
    matchLabels:
      app.kubernetes.io/instance: good-wg
  policyTypes:
    - Egress
  egress:
    - to:
        - ipBlock:
            cidr: ${peer_ip}/32
      ports:
        - protocol: UDP
          port: 51829
EOF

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
