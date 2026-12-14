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

	if *plan.ServiceAccount.AutomountServiceAccountToken {
		t.Fatal("ServiceAccount must disable automountServiceAccountToken")
	}

	depSpec := plan.Deployment.Spec
	if *depSpec.Replicas != 1 {
		t.Fatalf("expected 1 replica, got %v", *depSpec.Replicas)
	}
	if depSpec.Strategy.Type != "Recreate" {
		t.Fatal("Deployment strategy must be Recreate")
	}

	// Expired TTL must scale Deployment to 0.
	past := time.Now().UTC().Add(-time.Minute)
	expiredPlan, err := warden.BuildPlan(cell, warden.RenderConfig{ExpiresAt: &past})
	if err != nil {
		t.Fatal(err)
	}
	if *expiredPlan.Deployment.Spec.Replicas != 0 {
		t.Fatal("expired Cell must scale Deployment to 0 replicas")
	}

	// Persistent deregister Job renders cleanly.
	job := warden.BuildDeregisterJob(cell, warden.RenderConfig{})
	if job.Kind != "Job" {
		t.Fatalf("expected Job, got %v", job.Kind)
	}
}

func TestRenderedExamplesLoadInCell(t *testing.T) {
	now := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	expires := now.Add(time.Hour)
	for _, name := range []string{"quickstart", "wireguard", "netbird"} {
		t.Run(name, func(t *testing.T) {
			cfg, err := v1alpha1.LoadFile("../../examples/" + name + ".yaml")
			if err != nil {
				t.Fatal(err)
			}
			// Bind to the pod interface so Kubernetes probes can reach the container.
			cfg.Spec.Listen = nil
			plan, err := warden.BuildPlan(cfg, warden.RenderConfig{Now: now, ExpiresAt: &expires})
			if err != nil {
				t.Fatal(err)
			}
			loaded, err := v1alpha1.ParseYAML([]byte(plan.ConfigMap.Data["cell.yaml"]))
			if err != nil {
				t.Fatal(err)
			}
			if err = loaded.Validate(); err != nil {
				t.Fatal(err)
			}
			if loaded.Spec.Overlay.Driver != cfg.Spec.Overlay.Driver ||
				len(loaded.PlanRoutes()) != 1 {
				t.Fatal("render lost driver or route")
			}
		})
	}
}
