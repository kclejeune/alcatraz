package proxy_test

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/kclejeune/alcatraz/api/v1alpha1"
	"github.com/kclejeune/alcatraz/internal/driver"
	"github.com/kclejeune/alcatraz/internal/proxy"
)

type echoDriver struct {
	prefix netip.Prefix
}

func (e *echoDriver) Name() string                     { return "echo" }
func (e *echoDriver) Class() driver.Class              { return driver.Userspace }
func (e *echoDriver) Capabilities() driver.Caps        { return driver.Caps{} }
func (e *echoDriver) Validate(_ json.RawMessage) error { return nil }

func (e *echoDriver) Up(
	_ context.Context,
	_ json.RawMessage,
	_ driver.Credentials,
	_ driver.StateStore,
) error {
	return nil
}

func (e *echoDriver) Resolve(_ context.Context, _ string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("100.64.0.10")}, nil
}
func (e *echoDriver) Prefixes() []netip.Prefix      { return []netip.Prefix{e.prefix} }
func (e *echoDriver) Status() driver.Status         { return driver.Status{Up: true} }
func (e *echoDriver) Close(_ context.Context) error { return nil }
func (e *echoDriver) Deregister(_ context.Context) error {
	return nil
}

func (e *echoDriver) Dial(_ context.Context, _, _ string) (net.Conn, error) {
	client, server := net.Pipe()
	go func() {
		defer server.Close()
		_, _ = io.Copy(server, server)
	}()
	return client, nil
}

func TestTCPRoute_AllowAndReject(t *testing.T) {
	drv := &echoDriver{prefix: netip.MustParsePrefix("100.64.0.0/10")}
	dialer := driver.NewDialer(drv)

	route := v1alpha1.RouteSpec{
		Name:     "echo",
		Listen:   v1alpha1.RouteListenSpec{Port: 0, Protocol: v1alpha1.ProtocolTCP},
		Upstream: v1alpha1.UpstreamSpec{Host: "100.64.0.10", Port: 9000},
		Auth: v1alpha1.RouteAuthSpec{
			Inbound: v1alpha1.InboundAuthSpec{Mode: v1alpha1.InboundAuthNone},
		},
	}

	// Allowed: 127.0.0.1/32
	allowPolicy := &v1alpha1.SourcePolicy{CIDRs: []string{"127.0.0.1/32"}}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	r := proxy.NewTCPRoute("test-cell", route, "127.0.0.1", allowPolicy, dialer, nil, nil, nil, nil)
	addr, err := r.Listen(ctx)
	if err != nil {
		t.Fatalf("Listen: %v", err)
	}
	go func() { _ = r.Serve(ctx) }()

	conn, err := net.DialTimeout("tcp", addr.String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial allowed route: %v", err)
	}
	defer conn.Close()

	msg := "hello alcatraz"
	if _, err := conn.Write([]byte(msg)); err != nil {
		t.Fatalf("write: %v", err)
	}
	buf := make([]byte, len(msg))
	if _, err := io.ReadFull(conn, buf); err != nil {
		t.Fatalf("read echo: %v", err)
	}
	if string(buf) != msg {
		t.Fatalf("got %q, want %q", string(buf), msg)
	}

	// Rejected: allowlist excludes 127.0.0.1
	denyPolicy := &v1alpha1.SourcePolicy{CIDRs: []string{"192.0.2.0/24"}}
	r2 := proxy.NewTCPRoute("test-cell", route, "127.0.0.1", denyPolicy, dialer, nil, nil, nil, nil)
	addr2, err := r2.Listen(ctx)
	if err != nil {
		t.Fatalf("Listen denied route: %v", err)
	}
	go func() { _ = r2.Serve(ctx) }()

	conn2, err := net.DialTimeout("tcp", addr2.String(), 2*time.Second)
	if err != nil {
		t.Fatalf("tcp connect: %v", err)
	}
	defer conn2.Close()
	_ = conn2.SetReadDeadline(time.Now().Add(time.Second))
	one := make([]byte, 1)
	if _, err := conn2.Read(one); err == nil {
		t.Fatal("expected rejected connection to be closed immediately")
	}
}
