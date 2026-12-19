package cell

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/kclejeune/alcatraz/api/v1alpha1"
	"github.com/kclejeune/alcatraz/internal/audit"
	"github.com/kclejeune/alcatraz/internal/auth"
	"github.com/kclejeune/alcatraz/internal/driver"
	"github.com/kclejeune/alcatraz/internal/secrets"
	"github.com/kclejeune/alcatraz/internal/ui"
)

type stubOverlayDriver struct {
	backendAddr string
	prefix      netip.Prefix
}

func (d *stubOverlayDriver) Name() string        { return "stub" }
func (d *stubOverlayDriver) Class() driver.Class { return driver.Userspace }
func (d *stubOverlayDriver) Capabilities() driver.Caps {
	return driver.Caps{}
}
func (d *stubOverlayDriver) Validate(json.RawMessage) error { return nil }
func (d *stubOverlayDriver) Up(
	context.Context,
	json.RawMessage,
	driver.Credentials,
	driver.StateStore,
) error {
	return nil
}

func (d *stubOverlayDriver) Dial(ctx context.Context, network, _ string) (net.Conn, error) {
	var nd net.Dialer
	return nd.DialContext(ctx, network, d.backendAddr)
}

func (d *stubOverlayDriver) Resolve(_ context.Context, _ string) ([]netip.Addr, error) {
	return []netip.Addr{d.prefix.Addr()}, nil
}
func (d *stubOverlayDriver) Prefixes() []netip.Prefix         { return []netip.Prefix{d.prefix} }
func (d *stubOverlayDriver) Status() driver.Status            { return driver.Status{Up: true} }
func (d *stubOverlayDriver) Close(context.Context) error      { return nil }
func (d *stubOverlayDriver) Deregister(context.Context) error { return nil }

func reserveFreePort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func TestRouteManager_IncrementalAndDisabledPathDeny(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("backend:" + r.URL.Path))
	}))
	defer backend.Close()

	drv := &stubOverlayDriver{
		backendAddr: backend.Listener.Addr().String(),
		prefix:      netip.MustParsePrefix("100.64.0.10/32"),
	}
	dialer := driver.NewDialer(drv)

	sharedPort := reserveFreePort(t)
	otherPort := reserveFreePort(t)

	cfg := &v1alpha1.Cell{
		APIVersion: v1alpha1.APIVersion,
		Kind:       v1alpha1.KindCell,
		Metadata:   v1alpha1.ObjectMeta{Name: "rm-test"},
		Spec: v1alpha1.CellSpec{
			Overlay: v1alpha1.OverlaySpec{
				Driver:         "tailscale",
				CredentialsRef: &v1alpha1.SecretRef{Name: "ts-key"},
			},
			Listen:  &v1alpha1.ListenDefaults{Address: "127.0.0.1"},
			Sources: &v1alpha1.SourcePolicy{CIDRs: []string{"127.0.0.0/8"}},
			Routes: []v1alpha1.RouteSpec{
				{
					Name: "root",
					Listen: v1alpha1.RouteListenSpec{
						Port:     sharedPort,
						Protocol: v1alpha1.ProtocolHTTP,
						Hosts:    []string{"app.local"},
						Paths:    []string{"/"},
					},
					Upstream: v1alpha1.UpstreamSpec{Host: "100.64.0.10", Port: 80},
					Auth: v1alpha1.RouteAuthSpec{
						Inbound: v1alpha1.InboundAuthSpec{
							Mode:                 v1alpha1.InboundAuthNone,
							AllowUnauthenticated: true,
						},
					},
				},
				{
					Name: "admin",
					Listen: v1alpha1.RouteListenSpec{
						Port:     sharedPort,
						Protocol: v1alpha1.ProtocolHTTP,
						Hosts:    []string{"app.local"},
						Paths:    []string{"/admin"},
					},
					Upstream: v1alpha1.UpstreamSpec{Host: "100.64.0.10", Port: 80},
					Auth: v1alpha1.RouteAuthSpec{
						Inbound: v1alpha1.InboundAuthSpec{
							Mode:                 v1alpha1.InboundAuthNone,
							AllowUnauthenticated: true,
						},
					},
				},
				{
					Name: "other",
					Listen: v1alpha1.RouteListenSpec{
						Port:     otherPort,
						Protocol: v1alpha1.ProtocolHTTP,
						Hosts:    []string{"other.local"},
					},
					Upstream: v1alpha1.UpstreamSpec{Host: "100.64.0.10", Port: 80},
					Auth: v1alpha1.RouteAuthSpec{
						Inbound: v1alpha1.InboundAuthSpec{
							Mode:                 v1alpha1.InboundAuthNone,
							AllowUnauthenticated: true,
						},
					},
				},
			},
		},
	}

	rm := &routeManager{
		auditor:      audit.NewLogger(io.Discard),
		cfg:          cfg,
		cellBindAddr: "127.0.0.1",
		dialer:       dialer,
		resolver:     secrets.NewFileResolver(t.TempDir()),
		prober:       newUpstreamProber("rm-test", dialer, nil, nil),
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	defer rm.StopAll()

	if err := rm.ReconcileState(ctx, ui.State{}); err != nil {
		t.Fatalf("initial reconcile: %v", err)
	}

	otherKey := routeGroupKey{
		bindAddr: "127.0.0.1",
		port:     otherPort,
		protocol: v1alpha1.ProtocolHTTP,
	}
	otherGroupBefore := rm.groups[otherKey]
	if otherGroupBefore == nil {
		t.Fatal("expected other group to be active")
	}

	// Disable "admin" on the shared port:
	// 1. "other" group MUST NOT be restarted (pointer unchanged).
	// 2. /admin MUST return 503 (never fall through to "/" root route!).
	// 3. /hello MUST still route to backend.
	if err := rm.ReconcileState(ctx, ui.State{
		RouteToggles: map[string]bool{"admin": false},
	}); err != nil {
		t.Fatalf("reconcile disable admin: %v", err)
	}

	if rm.groups[otherKey] != otherGroupBefore {
		t.Fatal("unrelated listener group was unexpectedly restarted")
	}

	client := &http.Client{Timeout: 2 * time.Second}
	doReq := func(path string) (int, string) {
		t.Helper()
		req, err := http.NewRequestWithContext(
			ctx,
			http.MethodGet,
			"http://127.0.0.1:"+strconv.Itoa(sharedPort)+path,
			nil,
		)
		if err != nil {
			t.Fatalf("new req: %v", err)
		}
		req.Host = "app.local"
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("do req %s: %v", path, err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}

	codeAdmin, _ := doReq("/admin/panel")
	if codeAdmin != http.StatusServiceUnavailable {
		t.Fatalf("expected 503 for disabled /admin path, got %d", codeAdmin)
	}
	events := rm.auditor.Recent()
	if len(events) != 1 || events[0].Route != "admin" || events[0].Status != 503 {
		t.Fatalf("missing disabled handler audit: %+v", events)
	}
	codeRoot, bodyRoot := doReq("/hello")
	if codeRoot != http.StatusOK || bodyRoot != "backend:/hello" {
		t.Fatalf("expected 200 backend:/hello, got %d %q", codeRoot, bodyRoot)
	}

	// Invalid candidate must fail validation BEFORE touching any live listener.
	if err := rm.ReconcileState(ctx, ui.State{
		DynamicRoutes: []v1alpha1.RouteSpec{{Name: "broken"}},
	}); err == nil {
		t.Fatal("expected invalid dynamic route to fail pre-teardown validation")
	}
	if rm.groups[otherKey] != otherGroupBefore {
		t.Fatal("failed validation should not have disturbed live listener groups")
	}
}

func TestUpstreamProber_TCPAndHTTP(t *testing.T) {
	backend := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ok" {
			w.WriteHeader(http.StatusOK)
			return
		}
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer backend.Close()

	drv := &stubOverlayDriver{
		backendAddr: backend.Listener.Addr().String(),
		prefix:      netip.MustParsePrefix("100.64.0.10/32"),
	}
	prober := newUpstreamProber("probe-test", driver.NewDialer(drv), nil, nil)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	defer prober.Stop()

	routes := []v1alpha1.RouteSpec{
		{
			Name: "good",
			Upstream: v1alpha1.UpstreamSpec{
				Host: "100.64.0.10",
				Port: 80,
				HealthCheck: &v1alpha1.UpstreamHealthCheck{
					Enabled:  true,
					Interval: v1alpha1.Duration{Duration: 5 * time.Second},
					Timeout:  v1alpha1.Duration{Duration: time.Second},
					Path:     "/ok",
				},
			},
		},
		{
			Name: "bad",
			Upstream: v1alpha1.UpstreamSpec{
				Host: "100.64.0.10",
				Port: 80,
				HealthCheck: &v1alpha1.UpstreamHealthCheck{
					Enabled:  true,
					Interval: v1alpha1.Duration{Duration: 5 * time.Second},
					Timeout:  v1alpha1.Duration{Duration: time.Second},
					Path:     "/fail",
				},
			},
		},
	}
	prober.Update(ctx, routes)
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		goodUp, goodOK, _ := prober.Status("good")
		badUp, badOK, _ := prober.Status("bad")
		if goodOK && badOK {
			if !goodUp {
				t.Fatal("expected good route to be reachable")
			}
			if badUp {
				t.Fatal("expected bad route to be unreachable")
			}
			before := prober.loops["good"].done
			prober.Update(ctx, routes[:1])
			if prober.loops["good"].done != before {
				t.Fatal("unchanged probe restarted")
			}
			if _, ok, _ := prober.Status("bad"); ok {
				t.Fatal("removed probe retained stale results")
			}
			return
		}
		time.Sleep(25 * time.Millisecond)
	}
	t.Fatal("timed out waiting for upstream probe results")
}

func TestSharedOIDCCallbackAndReload(t *testing.T) {
	idp := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		issuer := "https://" + r.Host
		_ = json.NewEncoder(w).
			Encode(map[string]string{"issuer": issuer, "authorization_endpoint": issuer + "/authorize", "token_endpoint": issuer + "/token", "jwks_uri": issuer + "/keys"})
	}))
	defer idp.Close()
	dir := t.TempDir()
	if err := os.WriteFile(
		filepath.Join(dir, "secret"),
		[]byte("test-cookie-secret-material"),
		0o600,
	); err != nil {
		t.Fatal(err)
	}
	resolver := secrets.NewFileResolver(dir)
	port := reserveFreePort(t)
	cli := v1alpha1.OIDCClientConfig{
		Issuer:          idp.URL,
		ClientID:        "app",
		ClientSecretRef: v1alpha1.SecretRef{Name: "secret"},
		CookieSecretRef: v1alpha1.SecretRef{Name: "secret"},
		RedirectURL:     "https://app.local/admin/callback",
	}
	base := v1alpha1.RouteSpec{
		Name: "root",
		Listen: v1alpha1.RouteListenSpec{
			Port:     port,
			Protocol: v1alpha1.ProtocolHTTP,
			Hosts:    []string{"app.local"},
		},
		Upstream: v1alpha1.UpstreamSpec{Host: "100.64.0.10", Port: 80},
		Auth: v1alpha1.RouteAuthSpec{
			Inbound: v1alpha1.InboundAuthSpec{Mode: v1alpha1.InboundAuthNone},
		},
	}
	protected := base
	protected.Name = "protected"
	protected.Listen.Paths = []string{"/admin"}
	protected.Auth.Inbound = v1alpha1.InboundAuthSpec{
		Mode: v1alpha1.InboundAuthOIDC,
		OIDC: &v1alpha1.OIDCAuthConfig{ClientRef: "corp"},
	}
	cfg := &v1alpha1.Cell{
		APIVersion: v1alpha1.APIVersion,
		Kind:       v1alpha1.KindCell,
		Metadata:   v1alpha1.ObjectMeta{Name: "demo"},
		Spec: v1alpha1.CellSpec{
			Overlay: v1alpha1.OverlaySpec{
				Driver:         "tailscale",
				CredentialsRef: &v1alpha1.SecretRef{Name: "ts-key"},
			},
			Sources: &v1alpha1.SourcePolicy{
				CIDRs: []string{"127.0.0.0/8"},
			},
			OIDCClients: map[string]v1alpha1.OIDCClientConfig{"corp": cli},
			Routes:      []v1alpha1.RouteSpec{base, protected},
		},
	}
	clients, err := auth.BuildOIDCClients(cfg.Spec.OIDCClients, resolver, idp.Client())
	if err != nil {
		t.Fatal(err)
	}
	dialer := driver.NewDialer(&stubOverlayDriver{prefix: netip.MustParsePrefix("100.64.0.10/32")})
	rm := &routeManager{
		cfg:          cfg,
		auditor:      audit.NewLogger(io.Discard),
		cellBindAddr: "127.0.0.1",
		resolver:     resolver,
		oidcClients:  clients,
		dialer:       dialer,
		prober:       newUpstreamProber("demo", dialer, nil, nil),
	}
	defer rm.StopAll()
	if err := rm.Reconcile(t.Context()); err != nil {
		t.Fatal(err)
	}
	check := func() {
		req, err := http.NewRequestWithContext(
			t.Context(),
			http.MethodGet,
			"http://127.0.0.1:"+strconv.Itoa(port)+"/admin/callback",
			nil,
		)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = "app.local"
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != 400 || string(b) != "missing oidc state cookie\n" {
			t.Fatalf("wrong callback handler %d %s", resp.StatusCode, b)
		}
	}
	check()
	next := *cfg
	next.Spec.Routes = slices.Clone(cfg.Spec.Routes)
	next.Spec.Routes[1].Auth.Inbound.OIDC = &v1alpha1.OIDCAuthConfig{
		ClientRef:     "corp",
		AllowedGroups: []string{"ops"},
	}
	if len(RestartFields(cfg, &next)) != 0 {
		t.Fatal("route override required restart")
	}
	if err := rm.ReloadConfig(t.Context(), &next, nil); err != nil {
		t.Fatal(err)
	}
	check()
	cli.ClientID = "changed"
	next.Spec.OIDCClients = map[string]v1alpha1.OIDCClientConfig{"corp": cli}
	if !slices.Equal(RestartFields(cfg, &next), []string{"spec.oidcClients"}) {
		t.Fatal("client changes should require restart")
	}
}

func TestDynamicPolicyReloadFailsBeforePublication(t *testing.T) {
	store, err := ui.NewStore(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	route := v1alpha1.RouteSpec{
		Name: "inherited",
		Listen: v1alpha1.RouteListenSpec{
			Protocol: v1alpha1.ProtocolTCP,
			Port:     reserveFreePort(t),
		},
		Upstream: v1alpha1.UpstreamSpec{Host: "100.64.0.10", Port: 80},
		Auth: v1alpha1.RouteAuthSpec{
			Inbound: v1alpha1.InboundAuthSpec{Mode: v1alpha1.InboundAuthNone},
		},
	}
	if err = store.UpsertDynamicRouteValidated(route, nil); err != nil {
		t.Fatal(err)
	}
	current := &v1alpha1.Cell{
		Spec: v1alpha1.CellSpec{
			UI:      &v1alpha1.UISpec{Mode: v1alpha1.UIModeRoutes},
			Sources: &v1alpha1.SourcePolicy{CIDRs: []string{"10.0.0.0/8"}},
		},
	}
	next := *current
	next.Spec.Sources = &v1alpha1.SourcePolicy{CIDRs: []string{"0.0.0.0/0"}}
	rm := &routeManager{cfg: current, uiStore: store}
	if len(RestartFields(current, &next)) != 0 {
		t.Fatal("sources should be reloadable")
	}
	err = rm.ReloadConfig(t.Context(), &next, func() { t.Fatal("rejected change published") })
	if err == nil || !strings.Contains(err.Error(), "allowUnauthenticatedDynamicRoutes") ||
		rm.cfg != current {
		t.Fatalf("expected rejected reload: %v", err)
	}
}
