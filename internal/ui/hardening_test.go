package ui

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/kclejeune/alcatraz/api/v1alpha1"
)

func TestSPAAndAPIHardeningHeaders(t *testing.T) {
	store, err := NewStore("")
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(testCellWithUI(v1alpha1.UIModeView), nil, store, nil, nil, nil)
	h := srv.Handler()

	// 1. Embedded SPA must not allow 'unsafe-inline' in script-src and must set strict CSP.
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /: got %d", rec.Code)
	}
	csp := rec.Header().Get("Content-Security-Policy")
	scriptDirective := ""
	for _, part := range strings.Split(csp, ";") {
		part = strings.TrimSpace(part)
		if strings.HasPrefix(part, "script-src ") {
			scriptDirective = part
			break
		}
	}
	if scriptDirective == "" {
		t.Fatalf("missing script-src in CSP %q", csp)
	}
	if strings.Contains(scriptDirective, "'unsafe-inline'") {
		t.Fatalf("script-src must not permit 'unsafe-inline': %q", csp)
	}
	if !strings.Contains(csp, "base-uri 'none'") ||
		!strings.Contains(csp, "frame-ancestors 'none'") {
		t.Fatalf("expected base-uri and frame-ancestors restrictions in CSP %q", csp)
	}

	// 2. API responses must include Cache-Control: no-store and Referrer-Policy: no-referrer.
	apiRec := httptest.NewRecorder()
	h.ServeHTTP(apiRec, httptest.NewRequest(http.MethodGet, "/api/status", nil))
	if apiRec.Code != http.StatusOK {
		t.Fatalf("GET /api/status: got %d", apiRec.Code)
	}
	if got := apiRec.Header().Get("Cache-Control"); got != "no-store" {
		t.Fatalf("expected Cache-Control: no-store on /api/status, got %q", got)
	}
	if got := apiRec.Header().Get("Referrer-Policy"); got != "no-referrer" {
		t.Fatalf("expected Referrer-Policy: no-referrer, got %q", got)
	}
}

func TestCSRFOriginAndFetchMetadataChecks(t *testing.T) {
	store, err := NewStore("")
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(testCellWithUI(v1alpha1.UIModeToggle), nil, store, nil, nil, nil)
	h := srv.Handler()

	// Cross-site Fetch Metadata must be rejected even with X-Alcatraz-UI: 1.
	reqXS := httptest.NewRequest(http.MethodPost, "/api/routes/ssh/toggle", nil)
	reqXS.Host = "ui.example.com:9099"
	reqXS.Header.Set("X-Alcatraz-UI", "1")
	reqXS.Header.Set("Sec-Fetch-Site", "cross-site")
	recXS := httptest.NewRecorder()
	h.ServeHTTP(recXS, reqXS)
	if recXS.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-site mutation, got %d", recXS.Code)
	}

	// Mismatched Origin header must be rejected.
	reqBadOrigin := httptest.NewRequest(http.MethodPost, "/api/routes/ssh/toggle", nil)
	reqBadOrigin.Host = "ui.example.com:9099"
	reqBadOrigin.Header.Set("X-Alcatraz-UI", "1")
	reqBadOrigin.Header.Set("Origin", "https://evil.example.com")
	recBadOrigin := httptest.NewRecorder()
	h.ServeHTTP(recBadOrigin, reqBadOrigin)
	if recBadOrigin.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on mismatched Origin, got %d", recBadOrigin.Code)
	}

	wrongScheme := httptest.NewRequest(
		http.MethodPost,
		"http://ui.example.com:9099/api/routes/ssh/toggle",
		nil,
	)
	wrongScheme.Header.Set("X-Alcatraz-UI", "1")
	wrongScheme.Header.Set("Origin", "https://ui.example.com:9099")
	rejected := httptest.NewRecorder()
	h.ServeHTTP(rejected, wrongScheme)
	if rejected.Code != http.StatusForbidden {
		t.Fatal("scheme mismatch allowed")
	}
	edge := testCellWithUI(v1alpha1.UIModeToggle)
	edge.Spec.UI.PublicOrigin = "https://ui.example.com:9099"
	accepted := httptest.NewRecorder()
	NewServer(edge, nil, store, nil, nil, nil).Handler().ServeHTTP(accepted, wrongScheme)
	if accepted.Code != http.StatusOK {
		t.Fatal("configured edge origin rejected")
	}
	// Same-origin Fetch Metadata + matching Origin succeeds.
	reqOK := httptest.NewRequest(
		http.MethodPost,
		"https://ui.example.com:9099/api/routes/ssh/toggle",
		nil,
	)
	reqOK.Host = "ui.example.com:9099"
	reqOK.Header.Set("X-Alcatraz-UI", "1")
	reqOK.Header.Set("Sec-Fetch-Site", "same-origin")
	reqOK.Header.Set("Origin", "https://ui.example.com:9099")
	recOK := httptest.NewRecorder()
	h.ServeHTTP(recOK, reqOK)
	if recOK.Code != http.StatusOK {
		t.Fatalf(
			"expected 200 on same-origin mutation, got %d body=%s",
			recOK.Code,
			recOK.Body.String(),
		)
	}
}

func TestAddRoute_RejectsPublicUnauthenticatedUnlessAllowed(t *testing.T) {
	store, err := NewStore("")
	if err != nil {
		t.Fatal(err)
	}
	cfg := testCellWithUI(v1alpha1.UIModeRoutes)
	srv := NewServer(cfg, nil, store, nil, nil, nil)
	h := srv.Handler()

	payload := []byte(`{
		"name": "public-http",
		"listen": {"port": 8090, "protocol": "http"},
		"upstream": {"host": "100.64.0.20", "port": 80},
		"sources": {"cidrs": ["0.0.0.0/0"]},
		"auth": {"inbound": {"mode": "none", "allowUnauthenticated": true}}
	}`)
	req := httptest.NewRequest(http.MethodPost, "/api/routes", bytes.NewReader(payload))
	req.Header.Set("X-Alcatraz-UI", "1")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden ||
		!strings.Contains(rec.Body.String(), "allowUnauthenticatedDynamicRoutes") {
		t.Fatalf(
			"expected 403 rejecting public unauthenticated dynamic route, got %d body=%q",
			rec.Code,
			rec.Body.String(),
		)
	}

	// Enabling policy explicitly permits it.
	cfg.Spec.UI.AllowUnauthenticatedDynamicRoutes = true
	srv.UpdateConfig(cfg)
	req2 := httptest.NewRequest(http.MethodPost, "/api/routes", bytes.NewReader(payload))
	req2.Header.Set("X-Alcatraz-UI", "1")
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusCreated {
		t.Fatalf(
			"expected 201 when allowUnauthenticatedDynamicRoutes is enabled, got %d body=%q",
			rec2.Code,
			rec2.Body.String(),
		)
	}
}

func TestWithLimits_ConcurrencyAndRateCap(t *testing.T) {
	block := make(chan struct{})
	entered := make(chan struct{}, 2)
	h := WithLimits(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		entered <- struct{}{}
		<-block
		w.WriteHeader(http.StatusOK)
	}), 1, 100, 100)

	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/", nil))
	}()
	<-entered

	// Second concurrent request must get 503.
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, httptest.NewRequest(http.MethodGet, "/", nil))
	if rec2.Code != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 when concurrency cap saturated, got %d", rec2.Code)
	}
	close(block)
	wg.Wait()

	// Rate cap returns 429 after burst exhausted.
	rateLimited := WithLimits(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}), 10, 1, 1)
	r1 := httptest.NewRecorder()
	req1 := httptest.NewRequest(http.MethodGet, "/", nil)
	req1.RemoteAddr = "198.51.100.1:1000"
	rateLimited.ServeHTTP(r1, req1)
	if r1.Code != http.StatusOK {
		t.Fatalf("first request expected 200, got %d", r1.Code)
	}
	r2 := httptest.NewRecorder()
	req2 := httptest.NewRequest(http.MethodGet, "/", nil)
	req2.RemoteAddr = "198.51.100.1:1001"
	rateLimited.ServeHTTP(r2, req2)
	if r2.Code != http.StatusTooManyRequests {
		t.Fatalf("second request expected 429, got %d", r2.Code)
	}
}

func TestDynamicRoute_AllowsOIDCClientRefAndBlocksInlineOIDC(t *testing.T) {
	cfg := testCellWithUI(v1alpha1.UIModeRoutes)
	cfg.Spec.UI.DynamicOIDCClients = []string{"corp-sso"}
	cfg.Spec.OIDCClients = map[string]v1alpha1.OIDCClientConfig{
		"corp-sso": {
			Issuer:          "https://idp.example.com",
			ClientID:        "alcatraz-cell",
			ClientSecretRef: v1alpha1.SecretRef{Name: "oidc-client"},
			CookieSecretRef: v1alpha1.SecretRef{Name: "oidc-cookie"},
			RedirectURL:     "https://apps.example.com/_alcatraz/callback",
		},
	}
	store, err := NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	srv := NewServer(cfg, nil, store, nil, nil, nil)
	h := srv.Handler()

	// /api/status lists configured oidcClients.
	stRec := httptest.NewRecorder()
	h.ServeHTTP(stRec, httptest.NewRequest(http.MethodGet, "/api/status", nil))
	if stRec.Code != http.StatusOK || !strings.Contains(stRec.Body.String(), `"corp-sso"`) {
		t.Fatalf(
			"expected oidcClients in /api/status, got %d body=%q",
			stRec.Code,
			stRec.Body.String(),
		)
	}

	// Dynamic route using pre-configured clientRef succeeds.
	okBody := `{
		"name": "grafana-oidc",
		"listen": {"port": 8091, "protocol": "http"},
		"upstream": {"host": "100.64.0.20", "port": 3000},
		"sources": {"cidrs": ["192.168.10.0/24"]},
		"auth": {"inbound": {"mode": "oidc", "oidc": {"clientRef": "corp-sso", "allowedGroups": ["ops"]}}}
	}`
	req := httptest.NewRequest(http.MethodPost, "/api/routes", strings.NewReader(okBody))
	req.Header.Set("X-Alcatraz-UI", "1")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusCreated {
		t.Fatalf(
			"expected 201 for dynamic route with oidc clientRef, got %d body=%q",
			rec.Code,
			rec.Body.String(),
		)
	}

	// Dynamic route with inline OIDC issuer/secrets is still rejected (403).
	badInline := `{
		"name": "evil-oidc",
		"listen": {"port": 8092, "protocol": "http"},
		"upstream": {"host": "100.64.0.20", "port": 3000},
		"sources": {"cidrs": ["192.168.10.0/24"]},
		"auth": {"inbound": {"mode": "oidc", "oidc": {"issuer": "https://evil.example.com", "clientID": "x", "clientSecretRef": {"name": "s"}, "cookieSecretRef": {"name": "c"}, "redirectURL": "https://a.example.com/cb"}}}
	}`
	req2 := httptest.NewRequest(http.MethodPost, "/api/routes", strings.NewReader(badInline))
	req2.Header.Set("X-Alcatraz-UI", "1")
	req2.Header.Set("Content-Type", "application/json")
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusForbidden {
		t.Fatalf(
			"expected 403 for inline OIDC dynamic route, got %d body=%q",
			rec2.Code,
			rec2.Body.String(),
		)
	}

	// Dynamic route with unknown clientRef is rejected (400).
	badRef := `{
		"name": "unknown-oidc",
		"listen": {"port": 8093, "protocol": "http"},
		"upstream": {"host": "100.64.0.20", "port": 3000},
		"sources": {"cidrs": ["192.168.10.0/24"]},
		"auth": {"inbound": {"mode": "oidc", "oidc": {"clientRef": "nope"}}}
	}`
	req3 := httptest.NewRequest(http.MethodPost, "/api/routes", strings.NewReader(badRef))
	req3.Header.Set("X-Alcatraz-UI", "1")
	req3.Header.Set("Content-Type", "application/json")
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusForbidden {
		t.Fatalf(
			"expected 403 for unknown oidc clientRef, got %d body=%q",
			rec3.Code,
			rec3.Body.String(),
		)
	}
}

func TestDynamicAuthOnRestartAndReload(t *testing.T) {
	cfg := testCellWithUI(v1alpha1.UIModeRoutes)
	r := cfg.Spec.Routes[0]
	r.Name = "dynamic"
	r.Listen.Port++
	dir := t.TempDir()
	store, err := NewStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err = store.UpsertDynamicRouteValidated(r, nil); err != nil {
		t.Fatal(err)
	}
	reopened, err := NewStore(dir)
	if err != nil {
		t.Fatal(err)
	}
	state := reopened.Snapshot()
	if _, err = state.Merged(cfg); err != nil {
		t.Fatal(err)
	}
	cfg.Spec.Sources.CIDRs = []string{"0.0.0.0/0"}
	if _, err = state.Merged(cfg); err == nil {
		t.Fatal("accepted inherited public CIDRs")
	}
	cfg.Spec.UI.AllowUnauthenticatedDynamicRoutes = true
	if _, err = state.Merged(cfg); err != nil {
		t.Fatal(err)
	}
	cfg.Spec.UI.AllowUnauthenticatedDynamicRoutes = false
	if _, err = state.Merged(cfg); err == nil {
		t.Fatal("ignored removed opt-in")
	}
}

func TestDynamicAuthDelegation(t *testing.T) {
	cfg := testCellWithUI(v1alpha1.UIModeRoutes)
	u := cfg.Spec.UI
	u.DynamicOIDCClients = []string{"corp"}
	cfg.Spec.OIDCClients = map[string]v1alpha1.OIDCClientConfig{
		"corp": {RedirectURL: "https://app.example/cb", AllowedGroups: []string{"ops"}},
	}
	for _, o := range []v1alpha1.OIDCAuthConfig{
		{ClientRef: "admin"},
		{ClientRef: "corp", Scopes: []string{"other"}},
		{ClientRef: "corp", AllowedDomains: []string{"elsewhere.test"}},
		{ClientRef: "corp", RedirectURL: "https://other.example/cb"},
		{ClientRef: "corp", SessionTTL: v1alpha1.Duration{Duration: 1}},
	} {
		r := v1alpha1.RouteSpec{
			Auth: v1alpha1.RouteAuthSpec{
				Inbound: v1alpha1.InboundAuthSpec{Mode: v1alpha1.InboundAuthOIDC, OIDC: &o},
			},
		}
		if validateDynamicAuth(&cfg.Spec, r) == nil {
			t.Errorf("accepted unauthorized override %+v", o)
		}
	}
	h := &v1alpha1.TrustedHeaderAuthConfig{
		UserHeader: "Remote-User",
		From:       &v1alpha1.TrustedProxySpec{CIDRs: []string{"10.0.0.1/32"}},
	}
	u.DynamicTrustedHeader = h
	other := *h
	other.From = &v1alpha1.TrustedProxySpec{CIDRs: []string{"0.0.0.0/0"}}
	r := v1alpha1.RouteSpec{
		Auth: v1alpha1.RouteAuthSpec{
			Inbound: v1alpha1.InboundAuthSpec{
				Mode:          v1alpha1.InboundAuthTrustedHeader,
				TrustedHeader: &other,
			},
		},
	}
	if validateDynamicAuth(&cfg.Spec, r) == nil {
		t.Fatal("accepted unapproved proxy")
	}
	u.Mode = v1alpha1.UIModeView
	store, err := NewStore("")
	if err != nil {
		t.Fatal(err)
	}
	rec := httptest.NewRecorder()
	NewServer(
		cfg,
		nil,
		store,
		nil,
		nil,
		nil,
	).Handler().
		ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/api/status", nil))
	if rec.Code != 200 || strings.Contains(rec.Body.String(), "oidcClients") {
		t.Fatalf("unexpected view status %s", rec.Body.String())
	}
}
