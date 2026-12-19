package ui

import (
	"bytes"
	"context"
	"encoding/json"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/kclejeune/alcatraz/api/v1alpha1"
	"github.com/kclejeune/alcatraz/internal/audit"
	"github.com/kclejeune/alcatraz/internal/driver"
	"github.com/kclejeune/alcatraz/internal/metrics"
	"github.com/kclejeune/alcatraz/internal/tlsutil"
)

type stubPeerDriver struct {
	peers []driver.PeerInfo
}

func (d *stubPeerDriver) Name() string        { return "tailscale" }
func (d *stubPeerDriver) Class() driver.Class { return driver.Userspace }
func (d *stubPeerDriver) Capabilities() driver.Caps {
	return driver.Caps{}
}
func (d *stubPeerDriver) Validate(json.RawMessage) error { return nil }
func (d *stubPeerDriver) Up(
	context.Context,
	json.RawMessage,
	driver.Credentials,
	driver.StateStore,
) error {
	return nil
}

func (d *stubPeerDriver) Dial(context.Context, string, string) (net.Conn, error) {
	return nil, nil
}

func (d *stubPeerDriver) Resolve(context.Context, string) ([]netip.Addr, error) {
	return nil, nil
}
func (d *stubPeerDriver) Prefixes() []netip.Prefix         { return nil }
func (d *stubPeerDriver) Status() driver.Status            { return driver.Status{Up: true} }
func (d *stubPeerDriver) Close(context.Context) error      { return nil }
func (d *stubPeerDriver) Deregister(context.Context) error { return nil }
func (d *stubPeerDriver) Peers(context.Context) ([]driver.PeerInfo, error) {
	return d.peers, nil
}

func TestUIParity_UpdatePeersAuditAndLiveSummary(t *testing.T) {
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}
	cfg := testCellWithUI(v1alpha1.UIModeRoutes)
	cfg.Spec.UI.AllowedUpstreams = []string{"100.64.0.0/24", "*.allowed.ts.net"}

	drv := &stubPeerDriver{
		peers: []driver.PeerInfo{
			{Name: "app.allowed.ts.net", IPs: []string{"100.64.0.10"}, Online: true},
			{Name: "hostonly.allowed.ts.net", IPs: []string{"100.64.8.8"}, Online: true},
			{Name: "secret.other.ts.net", IPs: []string{"100.64.9.9"}, Online: true},
		},
	}
	auditor := audit.NewLogger(&bytes.Buffer{})
	auditor.Log(audit.Event{
		Route: "ssh", Source: "192.168.10.5", Identity: "alice", Status: 200, CloseReason: "ok",
	})
	auditor.Log(audit.Event{
		Route: "dyn", Source: "192.168.10.9", Identity: "bob", Status: 403, CloseReason: "denied",
	})

	srv := NewServer(cfg, drv, store, auditor, nil, nil)
	srv.SetProbeStatus(func(route string) (bool, bool, string) {
		if route == "ssh" {
			return true, true, ""
		}
		return false, true, "connection refused"
	})
	srv.SetRouteStats(func(route string) (metrics.RouteStats, bool) {
		if route == "ssh" {
			return metrics.RouteStats{
				TotalConns: 42,
				BytesIn:    1024,
				BytesOut:   2048,
				Errors:     1,
			}, true
		}
		return metrics.RouteStats{}, false
	})
	exp := time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)
	srv.SetCertInfo(func(route string) *tlsutil.CertInfo {
		if route == "ssh" {
			return &tlsutil.CertInfo{
				Subject:  "ssh.example.com",
				Issuer:   "Let's Encrypt",
				NotAfter: exp,
				DNSNames: []string{"ssh.example.com"},
			}
		}
		return nil
	})
	h := srv.Handler()

	// 1. GET /api/peers filters by allowedUpstreams.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/peers", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/peers: got %d %s", rec.Code, rec.Body.String())
	}
	var peersResp struct {
		Peers []driver.PeerInfo `json:"peers"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &peersResp); err != nil {
		t.Fatalf("unmarshal peers: %v", err)
	}
	if len(peersResp.Peers) != 2 || peersResp.Peers[0].Target != "100.64.0.10" ||
		peersResp.Peers[1].Target != "hostonly.allowed.ts.net" {
		t.Fatalf("expected allowed peers with safe targets, got %+v", peersResp.Peers)
	}

	// 2. POST a disabled dynamic route, then PUT without auth/enabled preserves both.
	disabled := false
	dyn := v1alpha1.RouteSpec{
		Name:     "dyn",
		Enabled:  &disabled,
		Listen:   v1alpha1.RouteListenSpec{Port: 8080, Protocol: v1alpha1.ProtocolHTTP},
		Upstream: v1alpha1.UpstreamSpec{Host: "100.64.0.10", Port: 80},
		Auth: v1alpha1.RouteAuthSpec{
			Inbound: v1alpha1.InboundAuthSpec{
				Mode: v1alpha1.InboundAuthTrustedHeader,
				TrustedHeader: &v1alpha1.TrustedHeaderAuthConfig{
					UserHeader: "X-Auth-User",
					From:       &v1alpha1.TrustedProxySpec{CIDRs: []string{"192.168.10.0/24"}},
				},
			},
		},
	}
	cfg.Spec.UI.DynamicTrustedHeader = dyn.Auth.Inbound.TrustedHeader
	raw, _ := json.Marshal(dyn)
	req := httptest.NewRequest(http.MethodPost, "/api/routes", bytes.NewReader(raw))
	req.Header.Set("X-Alcatraz-UI", "1")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf("POST /api/routes: got %d %s", rec.Code, rec.Body.String())
	}

	// Update upstream port to 8081 without sending auth or enabled.
	patchPayload := map[string]any{
		"name":     "dyn",
		"listen":   map[string]any{"port": 8080, "protocol": "http"},
		"upstream": map[string]any{"host": "100.64.0.10", "port": 8081},
	}
	raw, _ = json.Marshal(patchPayload)
	req = httptest.NewRequest(http.MethodPut, "/api/routes/dyn", bytes.NewReader(raw))
	req.Header.Set("X-Alcatraz-UI", "1")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("PUT /api/routes/dyn: got %d %s", rec.Code, rec.Body.String())
	}
	snap := store.Snapshot()
	if len(snap.DynamicRoutes) != 1 ||
		snap.DynamicRoutes[0].Auth.Inbound.Mode != v1alpha1.InboundAuthTrustedHeader ||
		snap.DynamicRoutes[0].IsEnabled() {
		t.Fatalf(
			"expected PUT to preserve trustedHeader auth and disabled state, got %+v",
			snap.DynamicRoutes,
		)
	}

	// Reject PUT violating allowedUpstreams.
	dyn.Upstream.Host = "100.64.9.9"
	raw, _ = json.Marshal(dyn)
	req = httptest.NewRequest(http.MethodPut, "/api/routes/dyn", bytes.NewReader(raw))
	req.Header.Set("X-Alcatraz-UI", "1")
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 for disallowed upstream on PUT, got %d", rec.Code)
	}

	// 3. GET /api/routes includes stats, tlsCert, reachable, and updated upstream.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/routes", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/routes: got %d", rec.Code)
	}
	var routesResp struct {
		Routes []routeSummary `json:"routes"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &routesResp); err != nil {
		t.Fatalf("unmarshal routes: %v", err)
	}
	if len(routesResp.Routes) != 2 {
		t.Fatalf("expected 2 routes, got %d", len(routesResp.Routes))
	}
	if routesResp.Routes[0].Stats == nil || routesResp.Routes[0].Stats.TotalConns != 42 {
		t.Fatalf("expected stats on ssh route, got %+v", routesResp.Routes[0].Stats)
	}
	if routesResp.Routes[0].TLSCert == nil ||
		routesResp.Routes[0].TLSCert.Subject != "ssh.example.com" {
		t.Fatalf("expected tlsCert on ssh route, got %+v", routesResp.Routes[0].TLSCert)
	}
	if routesResp.Routes[1].Upstream != "100.64.0.10:8081" {
		t.Fatalf(
			"expected updated upstream 100.64.0.10:8081, got %q",
			routesResp.Routes[1].Upstream,
		)
	}

	// 4. GET /api/audit?route=dyn&status=403 filters cleanly.
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/audit?route=dyn&status=403", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /api/audit: got %d", rec.Code)
	}
	var auditResp struct {
		Events []audit.Event `json:"events"`
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &auditResp); err != nil {
		t.Fatalf("unmarshal audit: %v", err)
	}
	if len(auditResp.Events) != 2 {
		t.Fatalf(
			"expected denied traffic and rejected configuration edit, got %+v",
			auditResp.Events,
		)
	}
	traffic, edit := auditResp.Events[0], auditResp.Events[1]
	if traffic.Identity != "bob" || traffic.Action != "" ||
		edit.Action != "PUT /api/routes/{name}" || edit.CloseReason != "configuration" ||
		edit.Generation != 2 {
		t.Fatalf("unexpected audit identities or generation: %+v", auditResp.Events)
	}
	for _, event := range auditResp.Events {
		if event.Route != "dyn" || event.Status != 403 {
			t.Fatalf("unexpected filtered event: %+v", event)
		}
	}
}

func TestRejectedAdminOperations(t *testing.T) {
	store, err := NewStore("")
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		method, path string
		failure      error
		status       int
	}{
		{"DELETE", "/api/routes/missing/toggle", nil, 404},
		{"POST", "/api/cell/reload", ErrManifestRejected, 400},
		{"POST", "/api/cell/reload", ErrRestartRequired, 409},
		{"POST", "/api/cell/reload", ErrCertificateRefresh, 500},
	} {
		srv := NewServer(
			testCellWithUI(v1alpha1.UIModeNetworks),
			nil,
			store,
			nil,
			func() error { return tc.failure },
			nil,
		)
		req := httptest.NewRequest(tc.method, tc.path, nil)
		req.Header.Set("X-Alcatraz-UI", "1")
		rec := httptest.NewRecorder()
		srv.Handler().ServeHTTP(rec, req)
		if rec.Code != tc.status || srv.Generation() != 0 {
			t.Fatalf("%s: got %d %s", tc.path, rec.Code, rec.Body)
		}
	}
}
