package proxy_test

import (
	"bufio"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/kclejeune/alcatraz/api/v1alpha1"
	"github.com/kclejeune/alcatraz/internal/driver"
	"github.com/kclejeune/alcatraz/internal/proxy"
)

func TestL7Route_StripsForgedIdentityHeadersAndEnforcesBodyLimit(t *testing.T) {
	var sawHeaders http.Header
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Set-Cookie", "app=ok; Path=/")
		w.Header().Add("Set-Cookie", "alcatraz_oidc_session_scope=spoof; Path=/")
		sawHeaders = r.Header.Clone()
		_, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, "body read error", http.StatusRequestEntityTooLarge)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok"))
	}))
	defer upstream.Close()

	drv := &localForwardDriver{targetAddr: upstream.Listener.Addr().String()}
	dialer := driver.NewDialer(drv)

	route := v1alpha1.RouteSpec{
		Name: "api",
		Listen: v1alpha1.RouteListenSpec{
			Port:     0,
			Protocol: v1alpha1.ProtocolHTTP,
		},
		Upstream: v1alpha1.UpstreamSpec{Host: "100.64.0.20", Port: 80},
		Auth: v1alpha1.RouteAuthSpec{
			Inbound: v1alpha1.InboundAuthSpec{Mode: v1alpha1.InboundAuthNone},
		},
		Limits: &v1alpha1.RouteLimits{
			MaxRequestBodyBytes: 16,
			RequestTimeout:      v1alpha1.Duration{Duration: 5 * time.Second},
		},
	}

	l7, err := proxy.NewL7Route(
		"test-cell",
		route,
		"127.0.0.1",
		"",
		&v1alpha1.SourcePolicy{CIDRs: []string{"127.0.0.1/32"}},
		dialer,
		nil,
		nil,
		nil,
		nil,
		nil,
	)
	if err != nil {
		t.Fatalf("NewL7Route: %v", err)
	}
	handler, cleanup := l7.BuildHandler(context.Background(), 0)
	defer cleanup()

	// 1. Forged identity and forwarding headers are stripped before reaching upstream.
	req := httptest.NewRequest(http.MethodPost, "/submit", strings.NewReader("small"))
	req.RemoteAddr = "127.0.0.1:40000"
	req.Header.Set("Cookie", "alcatraz_oidc_session_scope=secret; app=ok")
	req.Header.Set("Remote-User", "root")
	req.Header.Set("X-Forwarded-User", "admin")
	req.Header.Set("X-Real-IP", "10.0.0.1")
	req.Header.Set("Forwarded", "for=10.0.0.1")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 for small body, got %d", rec.Code)
	}
	for _, h := range []string{"Remote-User", "X-Forwarded-User", "X-Real-IP", "Forwarded"} {
		if got := sawHeaders.Get(h); got != "" {
			t.Errorf("upstream received forged header %s=%q", h, got)
		}
	}

	if sawHeaders.Get("Cookie") != "app=ok" || len(rec.Header().Values("Set-Cookie")) != 1 ||
		rec.Header().Get("Set-Cookie") != "app=ok; Path=/" {
		t.Fatal("reserved cookies leaked")
	}
	// 2. Oversized request body fails against MaxRequestBodyBytes.
	bigReq := httptest.NewRequest(
		http.MethodPost,
		"/submit",
		strings.NewReader(strings.Repeat("a", 128)),
	)
	bigReq.RemoteAddr = "127.0.0.1:40001"
	for _, upgrade := range []string{"", "websocket", "chunked"} {
		// A client-supplied Upgrade header must not lift the body limit.
		req := bigReq.Clone(bigReq.Context())
		req.Body = io.NopCloser(strings.NewReader(strings.Repeat("a", 128)))
		if upgrade == "chunked" {
			req.ContentLength = -1
			req.TransferEncoding = []string{"chunked"}
		} else if upgrade != "" {
			req.Header.Set("Upgrade", upgrade)
		}
		bigRec := httptest.NewRecorder()
		handler.ServeHTTP(bigRec, req)
		if bigRec.Code != http.StatusRequestEntityTooLarge {
			t.Fatalf(
				"expected oversized body to be rejected with Upgrade %q, got %d",
				upgrade,
				bigRec.Code,
			)
		}
	}
}

func TestL7Route_WebSocketOutlivesRequestLimits(t *testing.T) {
	const limit = 100 * time.Millisecond
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		conn, rw, err := http.NewResponseController(w).Hijack()
		if err != nil {
			t.Errorf("hijack: %v", err)
			return
		}
		defer conn.Close()
		_, _ = rw.WriteString(
			"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
		)
		_ = rw.Flush()
		_, _ = io.Copy(conn, rw)
	}))
	defer upstream.Close()

	l7, err := proxy.NewL7Route(
		"test-cell",
		v1alpha1.RouteSpec{
			Name:     "ws",
			Listen:   v1alpha1.RouteListenSpec{Protocol: v1alpha1.ProtocolHTTP},
			Upstream: v1alpha1.UpstreamSpec{Host: "100.64.0.20", Port: 80},
			Auth: v1alpha1.RouteAuthSpec{
				Inbound: v1alpha1.InboundAuthSpec{Mode: v1alpha1.InboundAuthNone},
			},
			Limits: &v1alpha1.RouteLimits{
				MaxRequestBodyBytes: 1,
				ReadTimeout:         v1alpha1.Duration{Duration: limit},
				RequestTimeout:      v1alpha1.Duration{Duration: limit},
			},
		},
		"127.0.0.1",
		"",
		&v1alpha1.SourcePolicy{CIDRs: []string{"127.0.0.1/32"}},
		driver.NewDialer(&localForwardDriver{targetAddr: upstream.Listener.Addr().String()}),
		nil,
		nil,
		nil,
		nil,
		nil,
	)
	if err != nil {
		t.Fatalf("NewL7Route: %v", err)
	}
	handler, cleanup := l7.BuildHandler(context.Background(), 0)
	defer cleanup()
	front := httptest.NewServer(handler)
	defer front.Close()

	conn, err := net.Dial("tcp", front.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.WriteString(
		conn,
		"GET /ws HTTP/1.1\r\nHost: app\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
	)
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatalf("read handshake: %v", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusSwitchingProtocols {
		t.Fatalf("expected 101, got %d", resp.StatusCode)
	}

	time.Sleep(3 * limit)
	if _, err := io.WriteString(conn, "ping"); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(br, got); err != nil || string(got) != "ping" {
		t.Fatalf("session did not outlive request limits: got %q err=%v", got, err)
	}
}

func TestUnsuccessfulUpgradeTimeout(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(time.Second):
		}
	}))
	defer upstream.Close()
	route := v1alpha1.RouteSpec{
		Name:     "slow",
		Listen:   v1alpha1.RouteListenSpec{Protocol: v1alpha1.ProtocolHTTP},
		Upstream: v1alpha1.UpstreamSpec{Host: "100.64.0.20", Port: 80},
		Auth: v1alpha1.RouteAuthSpec{
			Inbound: v1alpha1.InboundAuthSpec{Mode: v1alpha1.InboundAuthNone},
		},
		Limits: &v1alpha1.RouteLimits{
			RequestTimeout: v1alpha1.Duration{Duration: 100 * time.Millisecond},
		},
	}
	l7, err := proxy.NewL7Route(
		"cell",
		route,
		"127.0.0.1",
		"",
		nil,
		driver.NewDialer(&localForwardDriver{targetAddr: upstream.Listener.Addr().String()}),
		nil,
		nil,
		nil,
		nil,
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	h, cleanup := l7.BuildHandler(t.Context(), 0)
	defer cleanup()
	for _, upgrade := range []bool{false, true} {
		req := httptest.NewRequest(http.MethodGet, "/", nil)
		if upgrade {
			req.Header.Set("Connection", "Upgrade")
			req.Header.Set("Upgrade", "websocket")
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusGatewayTimeout {
			t.Errorf("upgrade %v: got %d", upgrade, rec.Code)
		}
	}
}
