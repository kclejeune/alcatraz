package ui

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/kclejeune/alcatraz/api/v1alpha1"
	"github.com/kclejeune/alcatraz/internal/audit"
	"github.com/kclejeune/alcatraz/internal/auth"
)

func TestUIACLs_VisibilityAndActions(t *testing.T) {
	cell := testCellWithUI(v1alpha1.UIModeNetworks)
	cell.Spec.Routes = append(cell.Spec.Routes, v1alpha1.RouteSpec{
		Name:     "grafana",
		Listen:   v1alpha1.RouteListenSpec{Port: 3000, Protocol: v1alpha1.ProtocolTCP},
		Upstream: v1alpha1.UpstreamSpec{Host: "100.64.0.12", Port: 3000},
		Auth: v1alpha1.RouteAuthSpec{
			Inbound: v1alpha1.InboundAuthSpec{Mode: v1alpha1.InboundAuthNone},
		},
	})
	cell.Spec.UI.ACLs = []v1alpha1.UIACLRule{
		{
			Name:      "devs-grafana",
			Subjects:  v1alpha1.UIACLSubject{Groups: []string{"devs"}},
			Routes:    []string{"grafana", "dev-*"},
			Providers: []string{"tailscale"},
			Actions:   []v1alpha1.UIAction{v1alpha1.UIActionView, v1alpha1.UIActionToggle},
		},
		{
			Name:     "ops-all",
			Subjects: v1alpha1.UIACLSubject{Users: []string{"ops@example.com"}},
			Routes:   []string{"*"},
			Actions:  []v1alpha1.UIAction{v1alpha1.UIActionAdmin},
		},
	}

	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	auditor := audit.NewLogger(&bytes.Buffer{})
	auditor.Log(audit.Event{Route: "ssh", Source: "192.168.10.2"})
	auditor.Log(audit.Event{Route: "grafana", Source: "192.168.10.3"})

	srv := NewServer(cell, nil, store, auditor, nil, nil)
	h := srv.Handler()

	withPrincipal := func(req *http.Request, p auth.Principal) *http.Request {
		return req.WithContext(auth.WithPrincipal(req.Context(), p))
	}

	// 1. Unknown user is denied by default when ACLs are configured.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, withPrincipal(
		httptest.NewRequest(http.MethodGet, "/api/routes", nil),
		auth.Principal{User: "stranger@example.com"},
	))
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for unmatched user, got %d", rec.Code)
	}

	// 2. Member of "devs" sees only "grafana" in /api/routes and /api/audit, can toggle grafana,
	//    cannot toggle ssh, and cannot reload TLS.
	dev := auth.Principal{User: "bob@example.com", Groups: []string{"devs"}}

	recRoutes := httptest.NewRecorder()
	h.ServeHTTP(recRoutes, withPrincipal(
		httptest.NewRequest(http.MethodGet, "/api/routes", nil),
		dev,
	))
	if recRoutes.Code != http.StatusOK {
		t.Fatalf("expected 200 for dev /api/routes, got %d", recRoutes.Code)
	}
	var routesResp struct {
		Routes []routeSummary `json:"routes"`
	}
	if err := json.Unmarshal(recRoutes.Body.Bytes(), &routesResp); err != nil {
		t.Fatalf("decode routes: %v", err)
	}
	if len(routesResp.Routes) != 1 || routesResp.Routes[0].Name != "grafana" ||
		!routesResp.Routes[0].CanToggle {
		t.Fatalf("unexpected dev routes: %+v", routesResp.Routes)
	}

	recAudit := httptest.NewRecorder()
	h.ServeHTTP(recAudit, withPrincipal(
		httptest.NewRequest(http.MethodGet, "/api/audit", nil),
		dev,
	))
	var auditResp struct {
		Events []audit.Event `json:"events"`
	}
	if err := json.Unmarshal(recAudit.Body.Bytes(), &auditResp); err != nil {
		t.Fatalf("decode audit: %v", err)
	}
	if len(auditResp.Events) != 1 || auditResp.Events[0].Route != "grafana" {
		t.Fatalf("expected dev audit to contain only grafana, got %+v", auditResp.Events)
	}

	// Dev can toggle grafana.
	reqTogOK := withPrincipal(
		httptest.NewRequest(http.MethodPost, "/api/routes/grafana/toggle", nil),
		dev,
	)
	reqTogOK.Header.Set("X-Alcatraz-UI", "1")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, reqTogOK)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected dev toggle grafana 200, got %d", rec.Code)
	}

	// Dev cannot toggle ssh.
	reqTogDeny := withPrincipal(
		httptest.NewRequest(http.MethodPost, "/api/routes/ssh/toggle", nil),
		dev,
	)
	reqTogDeny.Header.Set("X-Alcatraz-UI", "1")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, reqTogDeny)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected dev toggle ssh 403, got %d", rec.Code)
	}

	// Dev cannot reload TLS.
	reqReload := withPrincipal(
		httptest.NewRequest(http.MethodPost, "/api/cell/reload", nil),
		dev,
	)
	reqReload.Header.Set("X-Alcatraz-UI", "1")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, reqReload)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected dev reload 403, got %d", rec.Code)
	}

	// 3. ops@example.com sees both routes and can reload TLS.
	ops := auth.Principal{User: "ops@example.com"}
	recOpsReload := httptest.NewRecorder()
	reqOpsReload := withPrincipal(
		httptest.NewRequest(http.MethodPost, "/api/cell/reload", nil),
		ops,
	)
	reqOpsReload.Header.Set("X-Alcatraz-UI", "1")
	h.ServeHTTP(recOpsReload, reqOpsReload)
	if recOpsReload.Code != http.StatusOK {
		t.Fatalf("expected ops reload 200, got %d", recOpsReload.Code)
	}

	// 4. Ceiling still caps admin ACL rule (mode=toggle prevents reload even with actions:[admin]).
	eval := NewACLEvaluator(v1alpha1.UIModeToggle, cell.Spec.UI.ACLs)
	if eval.CanReload(ops, "tailscale") {
		t.Fatal("expected mode=toggle ceiling to cap admin ACL rule for reload")
	}
	if !eval.CanAction(ops, "tailscale", "ssh", v1alpha1.UIActionToggle) {
		t.Fatal("expected ops to be allowed toggle under mode=toggle")
	}
}
