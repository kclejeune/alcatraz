package warden_test

import (
	"slices"
	"strings"
	"testing"
	"time"

	core "k8s.io/api/core/v1"

	"github.com/kclejeune/alcatraz/api/v1alpha1"
	"github.com/kclejeune/alcatraz/internal/warden"
)

func TestBuildPlan_SeparateUIServiceEgressProbeAndResources(t *testing.T) {
	cell, err := v1alpha1.ParseYAML([]byte(`
apiVersion: alcatraz.kclj.io/v1alpha1
kind: Cell
metadata:
  name: public-cell
  namespace: alcatraz-cells
spec:
  overlay:
    driver: tailscale
    credentialsRef: { name: ts-authkey }
  lifecycle:
    mode: ephemeral
    ttl: 8h
  sources:
    cidrs: [192.168.10.0/24]
  exposure:
    serviceType: LoadBalancer
    externalTrafficPolicy: Local
  ui:
    mode: view
    port: 9099
    sources: { cidrs: [192.168.10.0/24] }
    auth:
      mode: none
      allowUnauthenticated: true
  resources:
    requests:
      cpu: 100m
      memory: 128Mi
    limits:
      cpu: "1"
      memory: 512Mi
    stateSizeLimit: 256Mi
  routes:
    - name: web
      listen: { port: 8080, protocol: http }
      upstream: { host: 100.64.0.10, port: 80 }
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

	// 1. Public LoadBalancer Service must NOT expose admin-ui.
	if plan.Service == nil || plan.Service.Spec.Type != core.ServiceTypeLoadBalancer {
		t.Fatalf("expected LoadBalancer data-plane Service, got %+v", plan.Service)
	}
	for _, p := range plan.Service.Spec.Ports {
		if p.Name == "admin-ui" || p.Port == 9099 {
			t.Fatalf("admin-ui port leaked into public Service: %+v", p)
		}
	}

	// 2. Admin UI must get its own internal ClusterIP Service.
	if plan.UIService == nil {
		t.Fatal("expected dedicated plan.UIService")
	}
	if plan.UIService.Name != "alcui-public-cell" {
		t.Fatalf("unexpected UI Service name %q", plan.UIService.Name)
	}
	if plan.UIService.Spec.Type != core.ServiceTypeClusterIP {
		t.Fatalf("expected UI Service to default to ClusterIP, got %q", plan.UIService.Spec.Type)
	}
	if len(plan.UIService.Spec.Ports) != 1 || plan.UIService.Spec.Ports[0].Port != 9099 {
		t.Fatalf("unexpected UI Service ports: %+v", plan.UIService.Spec.Ports)
	}

	// 3. Container args must enable --require-egress-filter by default.
	container := plan.Deployment.Spec.Template.Spec.Containers[0]
	if !slices.Contains(container.Args, "--require-egress-filter") {
		t.Fatalf("expected --require-egress-filter in container args, got %v", container.Args)
	}

	// 4. Container resources and ephemeral state emptyDir sizeLimit must be bounded.
	if got := container.Resources.Requests.Cpu().String(); got != "100m" {
		t.Fatalf("expected CPU request 100m, got %q", got)
	}
	if got := container.Resources.Limits.Memory().String(); got != "512Mi" {
		t.Fatalf("expected memory limit 512Mi, got %q", got)
	}
	if container.Resources.Limits.StorageEphemeral().IsZero() {
		t.Fatal("expected non-zero ephemeral-storage limit default")
	}
	var stateVol *core.Volume
	for i := range plan.Deployment.Spec.Template.Spec.Volumes {
		v := &plan.Deployment.Spec.Template.Spec.Volumes[i]
		if v.Name == "state" {
			stateVol = v
		}
	}
	if stateVol == nil || stateVol.EmptyDir == nil || stateVol.EmptyDir.SizeLimit == nil ||
		stateVol.EmptyDir.SizeLimit.String() != "256Mi" {
		t.Fatalf("expected bounded state emptyDir sizeLimit 256Mi, got %+v", stateVol)
	}

	// 5. Pod-level SecurityContext must enforce non-root + RuntimeDefault seccomp.
	podSC := plan.Deployment.Spec.Template.Spec.SecurityContext
	if podSC == nil || podSC.RunAsNonRoot == nil || !*podSC.RunAsNonRoot ||
		podSC.SeccompProfile == nil || podSC.SeccompProfile.Type != core.SeccompProfileTypeRuntimeDefault {
		t.Fatalf("expected hardened PodSecurityContext, got %+v", podSC)
	}

	// Named clients project both secrets, even when only dynamic routes use them.
	cell.Spec.OIDCClients = map[string]v1alpha1.OIDCClientConfig{
		"corp": {
			Issuer:          "https://idp.example",
			ClientID:        "app",
			ClientSecretRef: v1alpha1.SecretRef{Name: "client-secret"},
			CookieSecretRef: v1alpha1.SecretRef{Name: "cookie-secret"},
		},
	}
	named, err := warden.BuildPlan(cell, warden.RenderConfig{ExpiresAt: &future})
	if err != nil {
		t.Fatal(err)
	}
	projected := map[string]bool{}
	for _, vol := range named.Deployment.Spec.Template.Spec.Volumes {
		if vol.Projected != nil {
			for _, source := range vol.Projected.Sources {
				if source.Secret != nil {
					projected[source.Secret.Name] = true
				}
			}
		}
	}
	if !projected["client-secret"] || !projected["cookie-secret"] {
		t.Fatalf("missing projections: %v", projected)
	}
	// 6. RequireImageDigest rejects mutable tags and accepts @sha256: digests.
	if _, err := warden.BuildPlan(cell, warden.RenderConfig{
		CellImage:          "ghcr.io/kclejeune/alcatraz-cell:v0.1.0",
		ExpiresAt:          &future,
		RequireImageDigest: true,
	}); err == nil || !strings.Contains(err.Error(), "@sha256:") {
		t.Fatalf("expected mutable tag rejection with RequireImageDigest, got %v", err)
	}
	if _, err := warden.BuildPlan(cell, warden.RenderConfig{
		CellImage:          "ghcr.io/kclejeune/alcatraz-cell@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		ExpiresAt:          &future,
		RequireImageDigest: true,
	}); err != nil {
		t.Fatalf("expected digest-pinned image to pass, got %v", err)
	}
}
