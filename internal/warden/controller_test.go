package warden

import (
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	core "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic/fake"
	ktest "k8s.io/client-go/testing"

	api "github.com/kclejeune/alcatraz/api/v1alpha1"
)

func TestObservedReadiness(t *testing.T) {
	dep := &unstructured.Unstructured{
		Object: map[string]any{
			"status": map[string]any{
				"observedGeneration": int64(1),
				"availableReplicas":  int64(1),
				"updatedReplicas":    int64(1),
				"readyReplicas":      int64(1),
			},
		},
	}
	dep.SetGeneration(2)
	if workloadPhase(dep) == "Ready" {
		t.Fatal("stale deployment")
	}
	dep.SetGeneration(1)
	if workloadPhase(dep) != "Ready" {
		t.Fatal("current deployment unavailable")
	}
}

func fakeController(
	t *testing.T,
) (*Controller, *unstructured.Unstructured, *fake.FakeDynamicClient) {
	t.Helper()
	u := &unstructured.Unstructured{
		Object: map[string]any{"apiVersion": api.APIVersion, "kind": "Cell"},
	}
	u.SetNamespace("test")
	u.SetName("demo")
	u.SetGeneration(1)
	u.SetUID("demo-uid")
	client := fake.NewSimpleDynamicClientWithCustomListKinds(
		runtime.NewScheme(),
		map[schema.GroupVersionResource]string{podGVR: "PodList", cellGVR: "CellList"},
		u,
	)
	return &Controller{client: client, logger: slog.Default()}, u, client
}

func TestStatusNoChurn(t *testing.T) {
	c, obj, client := fakeController(t)
	for _, phase := range []string{"Accepted", "Pending", "Ready", "Disabled", "Expired", "ApplyFailed"} {
		if err := c.patchStatus(t.Context(), obj, nil, phase); err != nil {
			t.Fatal(err)
		}
		if isCellReady(obj) != (phase == "Ready") {
			t.Fatal(phase)
		}
		n := len(client.Actions())
		if err := c.patchStatus(
			t.Context(),
			obj,
			nil,
			phase,
		); err != nil ||
			len(client.Actions()) != n {
			t.Fatal("unchanged status patched", phase, err)
		}
	}
}

func TestDeleteAfterFinalPatchFailure(t *testing.T) {
	c, obj, client := fakeController(t)
	ctx := context.Background()
	cell := &api.Cell{Metadata: api.ObjectMeta{Name: "demo"}}
	job := &unstructured.Unstructured{
		Object: map[string]any{
			"apiVersion": "batch/v1",
			"kind":       "Job",
			"status": map[string]any{
				"conditions": []any{map[string]any{"type": "Complete", "status": "True"}},
			},
		},
	}
	job.SetName("alcatraz-demo-deregister")
	job.SetNamespace("test")
	job.SetAnnotations(map[string]string{"alcatraz.kclj.io/cell-uid": "demo-uid"})
	if _, err := client.Resource(jobGVR).
		Namespace("test").
		Create(ctx, job, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	once := true
	client.PrependReactor("patch", "cells", func(a ktest.Action) (bool, runtime.Object, error) {
		if once && a.GetSubresource() == "" {
			once = false
			return true, nil, errors.New("injected failure")
		}
		return false, nil, nil
	})
	if err := c.handleDelete(ctx, obj, cell); err == nil || once {
		t.Fatal("did not reach final patch", err)
	}
	next, err := client.Resource(cellGVR).Namespace("test").Get(ctx, "demo", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if err = c.handleDelete(ctx, next, cell); err != nil {
		t.Fatal(err)
	}
	for _, a := range client.Actions() {
		if a.Matches("patch", "jobs") {
			t.Fatal("recreated job after cleanup")
		}
	}
}

func TestDriverVerdictAndDeadline(t *testing.T) {
	cfg, err := api.LoadFile("../../examples/quickstart.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if _, err = BuildPlan(cfg, RenderConfig{}); err == nil {
		t.Fatal("render accepted missing absolute deadline")
	}
	future := time.Now().Add(time.Hour)
	cfg.Spec.Overlay.Driver = "wireguard"
	cfg.Spec.Overlay.WireGuard = json.RawMessage(`{"address":"10.44.0.2/24"}`)
	if _, err = BuildPlan(cfg, RenderConfig{ExpiresAt: &future}); err == nil {
		t.Fatal("render accepted obsolete driver config")
	}
}

func TestNamespaceFailureDoesNotStopWalk(t *testing.T) {
	c, _, client := fakeController(t)
	c.namespaces = []string{"bad", "test"}
	client.PrependReactor("list", "cells", func(a ktest.Action) (bool, runtime.Object, error) {
		if a.GetNamespace() == "bad" {
			return true, nil, errors.New("offline")
		}
		return false, nil, nil
	})
	seen := false
	err := c.forEachCell(
		t.Context(),
		func(u *unstructured.Unstructured) { seen = u.GetNamespace() == "test" },
	)
	if err == nil || !seen {
		t.Fatalf("err=%v, visited healthy namespace=%v", err, seen)
	}
}

func TestDesiredResourcesExcludeStatus(t *testing.T) {
	cfg, err := api.LoadFile("../../examples/quickstart.yaml")
	if err != nil {
		t.Fatal(err)
	}
	end := time.Now().Add(time.Hour)
	plan, err := BuildPlan(cfg, RenderConfig{ExpiresAt: &end})
	if err != nil {
		t.Fatal(err)
	}
	for _, doc := range []any{plan.Deployment, plan.Service, BuildDeregisterJob(cfg, RenderConfig{})} {
		raw, err := DesiredJSON(doc)
		if err != nil {
			t.Fatal(err)
		}
		var obj map[string]any
		if err = json.Unmarshal(raw, &obj); err != nil {
			t.Fatal(err)
		}
		if _, ok := obj["status"]; ok || obj["kind"] == nil {
			t.Fatal("invalid desired resource", obj["kind"])
		}
	}
}

func TestInvalidRenewalCondition(t *testing.T) {
	c, obj, _ := fakeController(t)
	cfg, err := api.LoadFile("../../examples/quickstart.yaml")
	if err != nil {
		t.Fatal(err)
	}
	spec, err := runtime.DefaultUnstructuredConverter.ToUnstructured(&cfg.Spec)
	if err != nil {
		t.Fatal(err)
	}
	obj.Object["spec"] = spec
	obj.SetAnnotations(map[string]string{"alcatraz.kclj.io/renew-until": "invalid"})
	obj.SetFinalizers([]string{FinalizerName})
	if err = c.reconcileOne(t.Context(), obj); err == nil {
		t.Fatal("invalid renewal accepted")
	}
	conditions, _, _ := unstructured.NestedSlice(obj.Object, "status", "conditions")
	if len(conditions) == 0 {
		t.Fatal("missing conditions", err)
	}
	accepted := conditions[0].(map[string]any)
	if accepted["status"] != "False" || accepted["reason"] != "Invalid" ||
		!strings.Contains(accepted["message"].(string), "renew-until") {
		t.Fatal(accepted)
	}
}

func TestObservedPhaseRequiresRuntimeAndScaleDown(t *testing.T) {
	status := map[string]any{
		"observedGeneration": int64(3),
		"replicas":           int64(1),
		"readyReplicas":      int64(1),
		"availableReplicas":  int64(1),
		"updatedReplicas":    int64(1),
	}
	dep := &unstructured.Unstructured{Object: map[string]any{"status": status}}
	dep.SetGeneration(3)
	cfg := &api.Cell{}
	if phase, msg := observedPhase(dep, cfg, false); phase != "Unverified" || msg == "" {
		t.Fatal(phase, msg)
	}
	cfg.Spec.Health = &api.EndpointConfig{Port: 8081}
	if phase, _ := observedPhase(dep, cfg, false); phase != "Ready" {
		t.Fatal(phase)
	}
	off := false
	cfg.Spec.Enabled = &off
	if phase, _ := observedPhase(dep, cfg, false); phase != "Pending" {
		t.Fatal(phase)
	}
	dep.SetGeneration(4)
	dep.Object["status"] = map[string]any{"observedGeneration": int64(3)}
	if phase, _ := observedPhase(dep, cfg, false); phase != "Pending" {
		t.Fatal(phase)
	}
	dep.Object["status"] = map[string]any{"observedGeneration": int64(4)}
	if phase, _ := observedPhase(dep, cfg, false); phase != "Disabled" {
		t.Fatal(phase)
	}
	if phase, _ := observedPhase(dep, cfg, true); phase != "Expired" {
		t.Fatal(phase)
	}
}

func TestDecodeFailurePreservesAcknowledgedDeadline(t *testing.T) {
	c, obj, _ := fakeController(t)
	end := time.Date(2030, 1, 1, 0, 0, 0, 123456789, time.UTC)
	if err := c.patchStatus(t.Context(), obj, &end, "Ready"); err != nil {
		t.Fatal(err)
	}
	obj.Object["spec"] = map[string]any{"lifecycle": map[string]any{"ttl": "bad duration"}}
	if err := c.reconcileOne(t.Context(), obj); err == nil {
		t.Fatal("expected decode failure")
	}
	got, _, _ := unstructured.NestedString(obj.Object, "status", "expiresAt")
	if got != end.Format(time.RFC3339Nano) || isCellReady(obj) {
		t.Fatalf("deadline=%q status=%v", got, obj.Object["status"])
	}
}

func TestMetadataDoesNotRollWorkload(t *testing.T) {
	cfg, err := api.LoadFile("../../examples/quickstart.yaml")
	if err != nil {
		t.Fatal(err)
	}
	end := time.Date(2030, 1, 1, 0, 0, 0, 123456789, time.UTC)
	opts := RenderConfig{ExpiresAt: &end, Now: end.Add(-time.Hour)}
	a, err := BuildPlan(cfg, opts)
	if err != nil {
		t.Fatal(err)
	}
	cfg.Metadata.Annotations = map[string]string{
		"alcatraz.kclj.io/renew-until": end.Format(time.RFC3339Nano),
	}
	cfg.Metadata.Labels = map[string]string{"team": "new"}
	b, err := BuildPlan(cfg, opts)
	if err != nil {
		t.Fatal(err)
	}
	if a.ConfigMap.Data["cell.yaml"] != b.ConfigMap.Data["cell.yaml"] ||
		strings.Contains(b.ConfigMap.Data["cell.yaml"], "status:") {
		t.Fatal("controller metadata leaked into runtime manifest")
	}
	args := b.Deployment.Spec.Template.Spec.Containers[0].Args
	if args[len(args)-1] != end.Format(time.RFC3339Nano) {
		t.Fatal(args)
	}
}

func TestTeardownWaitClearsReady(t *testing.T) {
	c, obj, client := fakeController(t)
	if err := c.patchStatus(t.Context(), obj, nil, "Ready"); err != nil {
		t.Fatal(err)
	}
	job := &unstructured.Unstructured{
		Object: map[string]any{"apiVersion": "batch/v1", "kind": "Job"},
	}
	job.SetName("alcatraz-demo-deregister")
	job.SetNamespace("test")
	job.SetAnnotations(map[string]string{"alcatraz.kclj.io/cell-uid": "demo-uid"})
	if _, err := client.Resource(jobGVR).
		Namespace("test").
		Create(t.Context(), job, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := c.handleDelete(
		t.Context(),
		obj,
		&api.Cell{Metadata: api.ObjectMeta{Name: "demo"}},
	); err != nil {
		t.Fatal(err)
	}
	if isCellReady(obj) {
		t.Fatal("pending deregistration left Ready true")
	}
}

func TestFleetDoesNotTrustOldPhaseAfterFailedStatusWrite(t *testing.T) {
	for _, phase := range []string{"Ready", "Pending", "Disabled", "Unverified", "Expired"} {
		t.Run(phase, func(t *testing.T) {
			c, obj, client := fakeController(t)
			c.namespaces = []string{"test"}
			if err := c.patchStatus(t.Context(), obj, nil, phase); err != nil {
				t.Fatal(err)
			}
			client.PrependReactor(
				"patch",
				"cells",
				func(a ktest.Action) (bool, runtime.Object, error) {
					if a.GetSubresource() == "status" {
						return true, nil, errors.New("status unavailable")
					}
					return false, nil, nil
				},
			)
			// The fixture has no spec. Its previous readiness must not mask this pass's failure.
			if err := c.reconcileAll(t.Context()); err != nil {
				t.Fatal(err)
			}
			snapshot, err := c.Snapshot(t.Context())
			if err != nil || len(snapshot.Cells) != 1 {
				t.Fatal(snapshot, err)
			}
			got := snapshot.Cells[0]
			if got.Up || got.Phase != "ReconcileFailed" ||
				!strings.Contains(got.Error, "status unavailable") ||
				snapshot.Totals.CellsUp != 0 {
				t.Fatalf("stale fleet snapshot: %+v", got)
			}
		})
	}
}

func TestServicesAreDisjointAndOwned(t *testing.T) {
	c, obj, client := fakeController(t)
	ctx := t.Context()
	for _, name := range []string{"foo", "foo-ui", strings.Repeat("a", 63)} {
		if serviceName(name, true) == serviceName(name+"-ui", false) ||
			len(serviceName(name, true)) > 63 ||
			len(serviceName(name, false)) > 63 {
			t.Fatal(name)
		}
	}
	obj.SetName("foo")
	svc := &core.Service{
		TypeMeta: metav1.TypeMeta{APIVersion: "v1", Kind: "Service"},
		ObjectMeta: metav1.ObjectMeta{
			Namespace: "test",
			Name:      serviceName("foo", true),
			Labels:    cellLabels("foo"),
		},
	}
	if err := c.applyService(ctx, obj, true, svc); err != nil {
		t.Fatal(err)
	}
	other := obj.DeepCopy()
	other.SetName("foo-ui")
	other.SetUID("other")
	if err := c.applyService(ctx, other, false, nil); err != nil {
		t.Fatal(err)
	}
	api := client.Resource(serviceGVR).Namespace("test")
	if _, err := api.Get(ctx, svc.Name, metav1.GetOptions{}); err != nil {
		t.Fatal(err)
	}
	other.SetName("foo")
	if c.applyService(ctx, other, true, nil) == nil ||
		c.applyService(ctx, other, true, svc) == nil {
		t.Fatal("foreign service modified")
	}
	if err := c.applyService(ctx, obj, true, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := api.Get(ctx, svc.Name, metav1.GetOptions{}); err == nil {
		t.Fatal("owned service not deleted")
	}
}

func TestRejectMalformedDigests(t *testing.T) {
	for _, image := range []string{"foo@sha256:", "foo@sha256:1234", "bad name@sha256:" + strings.Repeat("a", 64), "repo@sha256:" + strings.Repeat("g", 64)} {
		if checkImageDigest(image) == nil {
			t.Errorf("accepted %q", image)
		}
	}
}
