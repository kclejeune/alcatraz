package source

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kclejeune/alcatraz/api/v1alpha1"
)

func TestCrowdSecBouncer_StreamSyncAndUnban(t *testing.T) {
	var polls atomic.Int32
	lapi := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Api-Key") != "test-key" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if r.URL.Path != "/v1/decisions/stream" {
			http.NotFound(w, r)
			return
		}
		n := polls.Add(1)
		if n == 1 {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"new": []map[string]string{
					{"type": "ban", "scope": "Ip", "value": "203.0.113.5"},
					{"type": "ban", "scope": "Range", "value": "198.51.100.0/24"},
				},
			})
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"deleted": []map[string]string{
				{"type": "ban", "scope": "Ip", "value": "203.0.113.5"},
			},
		})
	}))
	defer lapi.Close()

	b, err := NewCrowdSecBouncer(&v1alpha1.CrowdSecConfig{
		Enabled:      true,
		LAPIURL:      lapi.URL,
		PollInterval: v1alpha1.Duration{Duration: 40 * time.Millisecond},
	}, "test-key", lapi.Client(), nil)
	if err != nil {
		t.Fatalf("NewCrowdSecBouncer: %v", err)
	}
	defer b.Close()

	if !b.IsBanned(netip.MustParseAddr("203.0.113.5")) {
		t.Fatal("expected 203.0.113.5 to be banned after initial sync")
	}
	if !b.IsBanned(netip.MustParseAddr("198.51.100.42")) {
		t.Fatal("expected 198.51.100.42 in banned CIDR to be banned")
	}
	if b.IsBanned(netip.MustParseAddr("192.0.2.1")) {
		t.Fatal("expected unlisted IP not to be banned")
	}

	// Wait for second poll to remove 203.0.113.5.
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if !b.IsBanned(netip.MustParseAddr("203.0.113.5")) {
			return
		}
		time.Sleep(15 * time.Millisecond)
	}
	t.Fatal("expected 203.0.113.5 to be unbanned after stream delete")
}
