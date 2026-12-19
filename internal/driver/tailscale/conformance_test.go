package tailscale_test

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"testing"
	"time"

	"tailscale.com/tsnet"

	"github.com/kclejeune/alcatraz/internal/driver"
	"github.com/kclejeune/alcatraz/internal/driver/conformance"
	"github.com/kclejeune/alcatraz/internal/driver/tailscale"
)

// TestTailscaleConformance runs the shared driver conformance suite against a local Headscale
// instance when ALCATRAZ_HEADSCALE_URL and ALCATRAZ_HEADSCALE_AUTHKEY are set.
// Use test/conformance/run-headscale.sh to spin up Headscale and invoke this test hermetically.
func TestTailscaleConformance(t *testing.T) {
	controlURL := os.Getenv("ALCATRAZ_HEADSCALE_URL")
	authKey := os.Getenv("ALCATRAZ_HEADSCALE_AUTHKEY")
	if controlURL == "" || authKey == "" {
		t.Skip(
			"set ALCATRAZ_HEADSCALE_URL and ALCATRAZ_HEADSCALE_AUTHKEY to run Headscale conformance",
		)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	// Start a remote tailnet peer hosting an echo server on port 9000.
	peer := &tsnet.Server{
		Dir:        t.TempDir(),
		Hostname:   "echo-peer",
		ControlURL: controlURL,
		AuthKey:    authKey,
		Ephemeral:  true,
		Logf:       func(string, ...any) {},
	}
	if _, err := peer.Up(ctx); err != nil {
		t.Fatalf("peer tsnet.Up: %v", err)
	}
	defer peer.Close()

	ln, err := peer.Listen("tcp", ":9000")
	if err != nil {
		t.Fatalf("peer Listen: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	cfgBytes, err := json.Marshal(tailscale.Config{
		ControlURL: controlURL,
		Hostname:   "alcatraz-cell-test",
	})
	if err != nil {
		t.Fatalf("marshal tailscale config: %v", err)
	}

	conformance.Run(t, conformance.SuiteConfig{
		NewDriver:    func() driver.Driver { return tailscale.New() },
		DriverConfig: cfgBytes,
		Credentials:  driver.Credentials{Raw: []byte(authKey), Ephemeral: true},
		EchoHost:     "echo-peer",
		EchoPort:     9000,
		OutsideIP:    "169.254.169.254",
		ScanInboundFn: func(ctx context.Context, overlayAddrs []netip.Addr) error {
			// Verify ShieldsUp blocks inbound connections including PeerAPI/common ports.
			ports := []uint16{22, 80, 443, 8080, 8081, 8443, 9000, 9090, 41641}
			for _, addr := range overlayAddrs {
				for _, port := range ports {
					probeCtx, pCancel := context.WithTimeout(ctx, 250*time.Millisecond)
					c, err := peer.Dial(probeCtx, "tcp", netip.AddrPortFrom(addr, port).String())
					pCancel()
					if err == nil {
						_ = c.Close()
						return fmt.Errorf(
							"unexpected open inbound TCP port %s:%d on tailscale cell",
							addr,
							port,
						)
					}
				}
			}
			return nil
		},
	})

	t.Run("persistent Close preserves node identity across restart", func(t *testing.T) {
		store, err := driver.NewFileStore(t.TempDir())
		if err != nil {
			t.Fatalf("NewFileStore: %v", err)
		}
		pCfg, _ := json.Marshal(tailscale.Config{
			ControlURL: controlURL,
			Hostname:   "alcatraz-persistent-test",
		})
		creds := driver.Credentials{Raw: []byte(authKey), Ephemeral: false}

		d1 := tailscale.New()
		if err := d1.Up(ctx, pCfg, creds, store); err != nil {
			t.Fatalf("first Up: %v", err)
		}
		addrs1 := d1.Status().OverlayAddrs
		if len(addrs1) == 0 {
			t.Fatal("expected overlay addresses on first Up")
		}
		if err := d1.Close(ctx); err != nil {
			t.Fatalf("Close: %v", err)
		}

		// Restart with empty authKey to prove persisted state (not a fresh registration) is reused.
		d2 := tailscale.New()
		if err := d2.Up(ctx, pCfg, driver.Credentials{Ephemeral: false}, store); err != nil {
			t.Fatalf("second Up after Close: %v", err)
		}
		defer func() {
			_ = d2.Deregister(ctx)
			_ = d2.Close(ctx)
		}()
		addrs2 := d2.Status().OverlayAddrs
		if len(addrs2) == 0 || addrs2[0] != addrs1[0] {
			t.Fatalf("identity changed across Close(): before=%v after=%v", addrs1, addrs2)
		}
		// Verify inbound peer scans remain blocked immediately across restart.
		for _, port := range []uint16{22, 80, 443, 8080, 8081, 8443, 9000, 9090, 41641} {
			probeCtx, pCancel := context.WithTimeout(ctx, 250*time.Millisecond)
			c, err := peer.Dial(probeCtx, "tcp", netip.AddrPortFrom(addrs2[0], port).String())
			pCancel()
			if err == nil {
				_ = c.Close()
				t.Fatalf(
					"unexpected open inbound TCP port %s:%d after persistent restart",
					addrs2[0],
					port,
				)
			}
		}
	})
}
