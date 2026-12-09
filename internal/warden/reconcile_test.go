package warden_test

import (
	"testing"
	"time"

	"github.com/kclejeune/alcatraz/api/v1alpha1"
	"github.com/kclejeune/alcatraz/internal/warden"
)

func TestBuildPlan_HardeningAndNetworkPolicy(t *testing.T) {
	cell, err := v1alpha1.ParseYAML([]byte(`
apiVersion: alcatraz.kclj.io/v1alpha1
kind: Cell
metadata:
  name: friend-ts
  namespace: cell-friend-ts
spec:
  overlay:
    driver: tailscale
    credentialsRef: { name: friend-ts-authkey, key: authkey }
  lifecycle:
    mode: ephemeral
    ttl: 8h
  sources:
    cidrs: [192.168.10.0/24]
  health:
    port: 8081
    sources: { cidrs: [192.168.10.1/32] }
  exposure:
    serviceType: LoadBalancer
    externalTrafficPolicy: Local
  routes:
    - name: nas-ssh
      listen: { port: 2222, protocol: tcp }
      upstream: { host: 100.101.12.4, port: 22 }
      auth: { inbound: { mode: none } }
`))
	if err != nil {
		t.Fatal(err)
	}

	future := time.Now().UTC().Add(time.Hour)
	plan, err := warden.BuildPlan(cell, warden.RenderConfig{ExpiresAt: &future})
	if err != nil {
		t.Fatalf("BuildPlan: %v", err)
	}

	if plan.ServiceAccount["automountServiceAccountToken"] != false {
		t.Fatal("ServiceAccount must disable automountServiceAccountToken")
	}

	depSpec := plan.Deployment["spec"].(map[string]any)
	if depSpec["replicas"] != 1 {
		t.Fatalf("expected 1 replica, got %v", depSpec["replicas"])
	}
	if depSpec["strategy"].(map[string]any)["type"] != "Recreate" {
		t.Fatal("Deployment strategy must be Recreate")
	}

	// Expired TTL must scale Deployment to 0.
	past := time.Now().UTC().Add(-time.Minute)
	expiredPlan, err := warden.BuildPlan(cell, warden.RenderConfig{ExpiresAt: &past})
	if err != nil {
		t.Fatal(err)
	}
	if expiredPlan.Deployment["spec"].(map[string]any)["replicas"] != 0 {
		t.Fatal("expired Cell must scale Deployment to 0 replicas")
	}

	// Persistent deregister Job renders cleanly.
	job := warden.BuildDeregisterJob(cell, warden.RenderConfig{})
	if job["kind"] != "Job" {
		t.Fatalf("expected Job, got %v", job["kind"])
	}
}
