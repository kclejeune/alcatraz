package ui

import (
	"errors"
	"testing"

	api "github.com/kclejeune/alcatraz/api/v1alpha1"
	"github.com/kclejeune/alcatraz/internal/auth"
	"github.com/kclejeune/alcatraz/internal/testutil"
)

func TestRejectedEditPreservesFractionalRate(t *testing.T) {
	dir := t.TempDir()
	s, err := NewStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	r := api.RouteSpec{
		Name:   "photos",
		Limits: &api.RouteLimits{RateLimit: &api.RateLimitSpec{RequestsPerSecond: 1.5, Burst: 5}},
	}
	if err = s.UpsertDynamicRouteValidated(r, nil); err != nil {
		t.Fatal(err)
	}
	rejected := errors.New("reject")
	err = s.ReplaceDynamicRouteValidated(
		r.Name,
		nil,
		func(current api.RouteSpec, _ []api.RouteSpec) (api.RouteSpec, error) {
			return mergeRouteEdit(current, api.RouteSpec{Limits: &api.RouteLimits{}}), rejected
		},
	)
	if !errors.Is(err, rejected) {
		t.Fatal(err)
	}
	disk, err := NewStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, store := range []*Store{s, disk} {
		sum := summarizeRoute(store.Snapshot().DynamicRoutes[0], nil, true, "ui")
		if sum.RatePolicy == nil || sum.RatePolicy.RequestsPerSecond != 1.5 {
			t.Fatal("rate changed before commit")
		}
	}
}

func TestViewCeilingAndPrune(t *testing.T) {
	acl := NewACLEvaluator(api.UIModeView, nil)
	if !acl.CanViewProvider(auth.Principal{}, "tailscale") ||
		acl.CanAction(auth.Principal{}, "tailscale", "ssh", api.UIActionToggle) {
		t.Fatal("incorrect view permissions")
	}
	s, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.ToggleRouteValidated("old", func(State) (bool, error) { return true, nil })
	if err != nil {
		t.Fatal(err)
	}
	cfg := &api.Cell{}
	if err = s.ReconcileManifest(
		cfg,
		func(State) error { return errors.New("failed") },
	); err == nil ||
		len(s.Snapshot().RouteToggles) != 1 {
		t.Fatal("failed reload lost override")
	}
	if err = s.ReconcileManifest(
		cfg,
		func(State) error { return nil },
	); err != nil ||
		len(s.Snapshot().RouteToggles) != 0 {
		t.Fatal("orphan override retained")
	}
}

func TestFailedRollbackDegradesUntilReconciled(t *testing.T) {
	s, err := NewStore("")
	if err != nil {
		t.Fatal(err)
	}
	s.path = t.TempDir() // A directory cannot be replaced by the state file.
	restore := errors.New("restore failed")
	s.SetOnApply(func(c State) error {
		if len(c.RouteToggles) == 0 {
			return restore
		}
		return nil
	})
	_, err = s.ToggleRouteValidated("old", func(State) (bool, error) { return true, nil })
	if !errors.Is(err, restore) || !s.Degraded() {
		t.Fatalf("rollback status %v: %v", s.Degraded(), err)
	}
	s.path = ""
	if err = s.ReconcileManifest(
		&api.Cell{},
		func(State) error { return nil },
	); err != nil ||
		s.Degraded() {
		t.Fatalf("failed to recover: %v", err)
	}
}

func TestUIContract(t *testing.T) {
	route := api.RouteSpec{
		Name:   "photos",
		Limits: &api.RouteLimits{RateLimit: &api.RateLimitSpec{RequestsPerSecond: 1.5, Burst: 5}},
	}
	route.Listen.Protocol = api.ProtocolHTTP
	route.Listen.Port = 8080
	route.Upstream.Host = "photos.example"
	route.Upstream.Port = 80
	testutil.CheckContract(t, "RouteSummary", summarizeRoute(route, nil, false, "ui"))
}

func TestSnapshotAndSourceReset(t *testing.T) {
	s, err := NewStore("")
	if err != nil {
		t.Fatal(err)
	}
	route := api.RouteSpec{Name: "app", Sources: &api.SourcePolicy{CIDRs: []string{"127.0.0.1/32"}}}
	route.Listen.Hosts = []string{"demo.local"}
	if err = s.UpsertDynamicRouteValidated(route, nil); err != nil {
		t.Fatal(err)
	}
	copyRoute := s.Snapshot().DynamicRoutes[0]
	copyRoute.Sources.CIDRs[0] = "modified"
	copyRoute.Listen.Hosts[0] = "other"
	current := s.Snapshot().DynamicRoutes[0]
	if current.Listen.Hosts[0] != "demo.local" || current.Sources.CIDRs[0] != "127.0.0.1/32" {
		t.Fatal("snapshot aliased stored policy")
	}
	if mergeRouteEdit(current, api.RouteSpec{Sources: &api.SourcePolicy{}}).Sources != nil {
		t.Fatal("explicit clear did not restore inheritance")
	}
	if mergeRouteEdit(current, api.RouteSpec{}).Sources == nil {
		t.Fatal("omission cleared sources")
	}
}
