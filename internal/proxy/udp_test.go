package proxy_test

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/kclejeune/alcatraz/api/v1alpha1"
	"github.com/kclejeune/alcatraz/internal/driver"
	"github.com/kclejeune/alcatraz/internal/proxy"
)

func TestUDPRoute_EchoAndAllowlist(t *testing.T) {
	// Upstream UDP echo server.
	upPC, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upPC.Close()
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := upPC.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = upPC.WriteTo(buf[:n], addr)
		}
	}()

	drv := &localForwardDriver{targetAddr: upPC.LocalAddr().String()}
	route := v1alpha1.RouteSpec{
		Name:     "dns-udp",
		Listen:   v1alpha1.RouteListenSpec{Port: 0, Protocol: v1alpha1.ProtocolUDP},
		Upstream: v1alpha1.UpstreamSpec{Host: "100.64.0.20", Port: 5353},
		Auth: v1alpha1.RouteAuthSpec{
			Inbound: v1alpha1.InboundAuthSpec{Mode: v1alpha1.InboundAuthNone},
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	u, err := proxy.NewUDPRoute(
		"test-cell",
		route,
		"127.0.0.1",
		&v1alpha1.SourcePolicy{CIDRs: []string{"127.0.0.1/32"}},
		driver.NewDialer(drv),
		nil,
		nil,
		nil,
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	addr, err := u.Listen(ctx)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = u.Serve(ctx) }()

	c, err := net.DialTimeout("udp4", addr.String(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	msg := "udp-echo-ok"
	if _, err := c.Write([]byte(msg)); err != nil {
		t.Fatal(err)
	}
	_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 64)
	n, err := c.Read(buf)
	if err != nil {
		t.Fatalf("read udp echo: %v", err)
	}
	if string(buf[:n]) != msg {
		t.Fatalf("got %q, want %q", string(buf[:n]), msg)
	}
}
