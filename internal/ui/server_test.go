package ui

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/kclejeune/alcatraz/api/v1alpha1"
	"github.com/kclejeune/alcatraz/internal/audit"
)

func testCellWithUI(mode v1alpha1.UIMode) *v1alpha1.Cell {
	return &v1alpha1.Cell{
		APIVersion: v1alpha1.APIVersion,
		Kind:       v1alpha1.KindCell,
		Metadata:   v1alpha1.ObjectMeta{Name: "demo"},
		Spec: v1alpha1.CellSpec{
			Overlay: v1alpha1.OverlaySpec{
				Driver:         "tailscale",
				CredentialsRef: &v1alpha1.SecretRef{Name: "ts-key"},
			},
			Sources: &v1alpha1.SourcePolicy{CIDRs: []string{"192.168.10.0/24"}},
			UI: &v1alpha1.UISpec{
				Mode:    mode,
				Port:    9099,
				Sources: &v1alpha1.SourcePolicy{CIDRs: []string{"192.168.10.0/24"}},
				Auth: &v1alpha1.InboundAuthSpec{
					Mode:                 v1alpha1.InboundAuthNone,
					AllowUnauthenticated: true,
				},
			},
			Routes: []v1alpha1.RouteSpec{
				{
					Name:     "ssh",
					Listen:   v1alpha1.RouteListenSpec{Port: 2222, Protocol: v1alpha1.ProtocolTCP},
					Upstream: v1alpha1.UpstreamSpec{Host: "100.64.0.10", Port: 22},
					Auth: v1alpha1.RouteAuthSpec{
						Inbound: v1alpha1.InboundAuthSpec{Mode: v1alpha1.InboundAuthNone},
					},
				},
			},
		},
	}
}

func TestUIModeCeilings(t *testing.T) {
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	auditor := audit.NewLogger(&bytes.Buffer{})
	srv := NewServer(testCellWithUI(v1alpha1.UIModeToggle), nil, store, auditor, nil, nil)
	h := srv.Handler()

	// Missing CSRF header is rejected.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPost, "/api/routes/ssh/toggle", nil))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 without X-Alcatraz-UI, got %d", rec.Code)
	}

	// Toggle succeeds under mode=toggle.
	req := httptest.NewRequest(http.MethodPost, "/api/routes/ssh/toggle", nil)
	req.Header.Set("X-Alcatraz-UI", "1")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for toggle, got %d %s", rec.Code, rec.Body.String())
	}

	validDynRoute := v1alpha1.RouteSpec{
		Name:     "dyn",
		Listen:   v1alpha1.RouteListenSpec{Port: 8080, Protocol: v1alpha1.ProtocolTCP},
		Upstream: v1alpha1.UpstreamSpec{Host: "100.64.0.11", Port: 80},
		Auth: v1alpha1.RouteAuthSpec{
			Inbound: v1alpha1.InboundAuthSpec{Mode: v1alpha1.InboundAuthNone},
		},
	}
	body, _ := json.Marshal(validDynRoute)

	// Adding a route is forbidden under mode=toggle (requires >= routes).
	reqAdd := httptest.NewRequest(http.MethodPost, "/api/routes", bytes.NewReader(body))
	reqAdd.Header.Set("X-Alcatraz-UI", "1")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, reqAdd)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for POST /api/routes in toggle mode, got %d", rec.Code)
	}

	// Under mode=routes, invalid route payload is rejected with 400.
	srvRoutes := NewServer(testCellWithUI(v1alpha1.UIModeRoutes), nil, store, auditor, nil, nil)
	h2 := srvRoutes.Handler()
	badBody, _ := json.Marshal(v1alpha1.RouteSpec{Name: "bad"})
	reqBad := httptest.NewRequest(http.MethodPost, "/api/routes", bytes.NewReader(badBody))
	reqBad.Header.Set("X-Alcatraz-UI", "1")
	rec = httptest.NewRecorder()
	h2.ServeHTTP(rec, reqBad)
	if rec.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 for invalid dynamic route, got %d", rec.Code)
	}

	// Valid dynamic route succeeds with 201, while deleting declarative route returns 409.
	reqAdd2 := httptest.NewRequest(http.MethodPost, "/api/routes", bytes.NewReader(body))
	reqAdd2.Header.Set("X-Alcatraz-UI", "1")
	rec = httptest.NewRecorder()
	h2.ServeHTTP(rec, reqAdd2)
	if rec.Code != http.StatusCreated {
		t.Fatalf(
			"expected 201 for POST /api/routes in routes mode, got %d %s",
			rec.Code,
			rec.Body.String(),
		)
	}

	reqDelDecl := httptest.NewRequest(http.MethodDelete, "/api/routes/ssh", nil)
	reqDelDecl.Header.Set("X-Alcatraz-UI", "1")
	rec = httptest.NewRecorder()
	h2.ServeHTTP(rec, reqDelDecl)
	if rec.Code != http.StatusConflict {
		t.Fatalf("expected 409 when deleting declarative route, got %d", rec.Code)
	}
}
