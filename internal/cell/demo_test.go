package cell

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"testing"
	"time"

	api "github.com/kclejeune/alcatraz/api/v1alpha1"
	"github.com/kclejeune/alcatraz/internal/audit"
	"github.com/kclejeune/alcatraz/internal/driver"
	"github.com/kclejeune/alcatraz/internal/lifecycle"
	"github.com/kclejeune/alcatraz/internal/ui"
)

func TestLocalDemo(t *testing.T) {
	backend := httptest.NewServer(
		http.HandlerFunc(
			func(w http.ResponseWriter, r *http.Request) { fmt.Fprint(w, "hello from "+r.URL.Path) },
		),
	)
	defer backend.Close()
	cfg, err := api.LoadFile("../../examples/quickstart.yaml")
	if err != nil {
		t.Fatal(err)
	}
	port := reserveFreePort(t)
	cfg.Spec.Routes = nil
	for _, name := range []string{"photos", "status"} {
		cfg.Spec.Routes = append(
			cfg.Spec.Routes,
			api.RouteSpec{
				Name: name,
				Listen: api.RouteListenSpec{
					Port:     port,
					Protocol: api.ProtocolHTTP,
					Hosts:    []string{"localhost"},
					Paths:    []string{"/" + name},
				},
				Upstream: api.UpstreamSpec{Host: "100.64.0.10", Port: 80},
				Auth: api.RouteAuthSpec{
					Inbound: api.InboundAuthSpec{Mode: api.InboundAuthNone},
				},
			},
		)
	}
	drv := &stubOverlayDriver{
		backendAddr: backend.Listener.Addr().String(),
		prefix:      netip.MustParsePrefix("100.64.0.10/32"),
	}
	log := audit.NewLogger(io.Discard)
	rm := &routeManager{
		cfg:          cfg,
		cellBindAddr: cfg.DefaultAddress(),
		dialer:       driver.NewDialer(drv),
		logger:       slog.Default(),
		auditor:      log,
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	defer rm.StopAll()
	if err := rm.Reconcile(ctx); err != nil {
		t.Fatal(err)
	}
	for _, r := range cfg.Spec.Routes {
		req, err := http.NewRequestWithContext(
			ctx,
			"GET",
			fmt.Sprintf("http://127.0.0.1:%d/%s", port, r.Name),
			nil,
		)
		if err != nil {
			t.Fatal(err)
		}
		req.Host = "localhost"
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		data, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil || string(data) != "hello from /"+r.Name {
			t.Fatalf("%s: %s %v", r.Name, data, err)
		}
		t.Logf("%s → %s", r.Name, data)
	}
	now := time.Now()
	deadline, err := lifecycle.ResolveDeadline(
		t.TempDir(),
		api.LifecycleEphemeral,
		time.Second,
		nil,
		now,
	)
	if err != nil {
		t.Fatal(err)
	}
	<-time.After(time.Until(*deadline))
	cancel()
	rm.StopAll()
	events := log.Recent()
	if len(events) != 2 || rm.Ready() {
		t.Fatalf("unexpected shutdown state: %+v", events)
	}
	for _, e := range events {
		t.Logf("audit route=%s status=%d", e.Route, e.Status)
	}
	t.Log("Demo deadline reached. Both routes stopped.")
}

func TestRestartFields(t *testing.T) {
	a := &api.Cell{}
	b := *a
	b.Spec.Routes = []api.RouteSpec{{Name: "ok"}}
	if len(RestartFields(a, &b)) != 0 {
		t.Fatal("routes should reload")
	}
	b.Spec.Lifecycle.Mode = api.LifecycleEphemeral
	b.Spec.Health = &api.EndpointConfig{Port: 8090}
	b.Metadata.Name = "other"
	fields := RestartFields(a, &b)
	for _, key := range []string{"spec.lifecycle", "spec.health", "metadata"} {
		if !slices.Contains(fields, key) {
			t.Fatal(fields)
		}
	}
}

func TestRestartEquivalentDefaults(t *testing.T) {
	a := api.Cell{}
	b := a
	on := true
	b.Spec.Enabled = &on
	b.Spec.Role = api.CellRoleDialer
	b.Spec.Lifecycle.Mode = api.LifecyclePersistent
	b.Spec.UI = &api.UISpec{Mode: api.UIModeOff}
	b.Spec.Listen = &api.ListenDefaults{}
	b.Spec.Overlay.Tailscale = []byte("{}")
	if fields := RestartFields(&a, &b); len(fields) != 0 {
		t.Fatal(fields)
	}
	a.Spec.Lifecycle.Mode = api.LifecycleEphemeral
	b.Spec.Lifecycle.Mode = api.LifecycleEphemeral
	b.Spec.Lifecycle.TTL.Duration = 24 * time.Hour
	a.Spec.Overlay.Tailscale = []byte(`{"hostname":"node"}`)
	b.Spec.Overlay.Tailscale = []byte(`{ "hostname" : "node" }`)
	if fields := RestartFields(&a, &b); len(fields) != 0 {
		t.Fatal(fields)
	}
	b.Spec.Lifecycle.TTL.Duration = time.Hour
	if fields := RestartFields(&a, &b); !slices.Equal(fields, []string{"spec.lifecycle"}) {
		t.Fatal(fields)
	}
}

func TestTLSOnlyRefresh(t *testing.T) {
	srv := ui.NewServer(
		&api.Cell{Spec: api.CellSpec{UI: &api.UISpec{Mode: api.UIModeNetworks}}},
		nil,
		nil,
		nil,
		nil,
		nil,
	)
	fail := func() error { return errors.New("refresh failed") }
	if err := refreshCertificates(
		fail,
		srv,
		false,
	); !errors.Is(err, ui.ErrTLSOnlyRefresh) ||
		srv.Generation() != 0 {
		t.Fatal(err, srv.Generation())
	}
	if err := refreshCertificates(
		func() error { return nil },
		srv,
		false,
	); err != nil ||
		srv.Generation() != 1 {
		t.Fatal(err, srv.Generation())
	}
	if err := refreshCertificates(
		fail,
		srv,
		true,
	); !errors.Is(err, ui.ErrCertificateRefresh) ||
		srv.Generation() != 1 {
		t.Fatal(err, srv.Generation())
	}
}
