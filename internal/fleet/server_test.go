package fleet

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/kclejeune/alcatraz/api/v1alpha1"
	"github.com/kclejeune/alcatraz/internal/testutil"
)

type mapResolver map[string][]byte

func (m mapResolver) Resolve(ref v1alpha1.SecretRef) ([]byte, error) {
	return m[ref.Name], nil
}

func TestPollingSourceAndFleetServer(t *testing.T) {
	cellA := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok-a" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		switch r.URL.Path {
		case "/api/status":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"cell":     "partner-a",
				"role":     "dialer",
				"driver":   "tailscale",
				"up":       true,
				"nodeName": "alcatraz-partner-a",
				"peers":    4,
			})
		case "/api/routes":
			up := true
			_ = json.NewEncoder(w).Encode(map[string]any{
				"routes": []map[string]any{
					{
						"name":        "grafana",
						"protocol":    "https",
						"port":        8443,
						"upstream":    "100.64.0.10:3000",
						"enabled":     true,
						"authMode":    "oidc",
						"sourceCidrs": []string{"192.168.10.0/24"},
						"crowdsec":    true,
						"reachable":   &up,
						"stats":       map[string]any{"totalConns": 100, "errors": 2},
					},
				},
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer cellA.Close()

	src := NewPollingSource([]CellEndpoint{
		{
			Name:     "partner-a",
			Network:  "partner-tailnet",
			APIURL:   cellA.URL,
			UIURL:    "https://partner-a-ui.home.arpa",
			TokenRef: &v1alpha1.SecretRef{Name: "tok-a"},
		},
		{
			Name:    "offline-cell",
			Network: "wg-lab",
			Driver:  "wireguard",
			APIURL:  "http://127.0.0.1:1",
		},
	}, mapResolver{"tok-a": []byte("tok-a")}, cellA.Client())

	snap, err := src.Snapshot(context.Background())
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if snap.Totals.Cells != 2 || snap.Totals.CellsUp != 1 {
		t.Fatalf("unexpected cell totals: %+v", snap.Totals)
	}
	if snap.Totals.RoutesActive != 1 || snap.Totals.Peers != 4 || snap.Totals.TotalConns != 100 {
		t.Fatalf("unexpected route/peer totals: %+v", snap.Totals)
	}

	srv := NewServer(src, ListenerSecurity{}, nil)
	h := srv.Handler()

	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/status", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/status: got %d", rec.Code)
	}
	var st map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &st); err != nil {
		t.Fatalf("unmarshal status: %v", err)
	}
	if st["mode"] != "fleet" {
		t.Fatalf("expected mode=fleet, got %+v", st)
	}

	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/fleet", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/fleet: got %d", rec.Code)
	}
	if rec.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatalf("expected X-Frame-Options: DENY")
	}
}

func TestUIContract(t *testing.T) {
	cells := []CellSummary{
		{
			Name:             "demo",
			ConfigOnly:       true,
			RoutesConfigured: 1, Phase: "Unverified",
			RoutesTotal: 1,
			Routes: []RouteBrief{
				{Name: "photos", Protocol: "http", Port: 8080, Enabled: true},
			},
		},
		{Name: "other", Error: "unavailable"},
	}
	testutil.CheckContract(
		t,
		"FleetSnapshot",
		Snapshot{Mode: "fleet", Partial: true, Cells: cells, Totals: ComputeTotals(cells)},
	)
}
