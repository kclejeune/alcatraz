package lifecycle_test

import (
	"testing"
	"time"

	"github.com/kclejeune/alcatraz/api/v1alpha1"
	"github.com/kclejeune/alcatraz/internal/lifecycle"
)

func TestResolveDeadline_PersistsAcrossRestarts(t *testing.T) {
	dir := t.TempDir()
	t0 := time.Date(2026, 12, 9, 12, 0, 0, 0, time.UTC)

	d1, err := lifecycle.ResolveDeadline(dir, v1alpha1.LifecycleEphemeral, 8*time.Hour, nil, t0)
	if err != nil {
		t.Fatalf("first resolve: %v", err)
	}
	want := t0.Add(8 * time.Hour)
	if !d1.Equal(want) {
		t.Fatalf("got %v, want %v", d1, want)
	}

	// Simulate restart 2 hours later: deadline must NOT be extended.
	d2, err := lifecycle.ResolveDeadline(
		dir,
		v1alpha1.LifecycleEphemeral,
		8*time.Hour,
		nil,
		t0.Add(2*time.Hour),
	)
	if err != nil {
		t.Fatalf("second resolve: %v", err)
	}
	if !d2.Equal(want) {
		t.Fatalf("restart extended deadline: got %v, want %v", d2, want)
	}

	// Explicit renewal extends the deadline.
	renewed, err := lifecycle.RenewDeadline(dir, 4*time.Hour, t0.Add(10*time.Hour))
	if err != nil {
		t.Fatalf("renew: %v", err)
	}
	if !renewed.Equal(t0.Add(14 * time.Hour)) {
		t.Fatalf("unexpected renewed deadline: %v", renewed)
	}
}
