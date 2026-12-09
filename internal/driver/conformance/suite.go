package conformance

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/netip"
	"testing"
	"time"

	"github.com/kclejeune/alcatraz/internal/driver"
)

// SuiteConfig parameterizes the shared driver conformance suite against a live test overlay.
type SuiteConfig struct {
	NewDriver     func() driver.Driver
	DriverConfig  json.RawMessage
	Credentials   driver.Credentials
	EchoHost      string
	EchoPort      int
	OutsideIP     string
	ScanInboundFn func(ctx context.Context, overlayAddrs []netip.Addr) error
}

// Run executes the shared M1 conformance checks that every Alcatraz userspace driver must pass.
func Run(t *testing.T, cfg SuiteConfig) {
	t.Helper()

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	drv := cfg.NewDriver()
	if drv.Class() != driver.Userspace {
		t.Fatalf("driver %q class is %s, want userspace", drv.Name(), drv.Class())
	}
	if err := drv.Validate(cfg.DriverConfig); err != nil {
		t.Fatalf("driver.Validate failed: %v", err)
	}

	store := driver.NewMemoryStore()
	if err := drv.Up(ctx, cfg.DriverConfig, cfg.Credentials, store); err != nil {
		t.Fatalf("driver.Up failed: %v", err)
	}
	defer func() {
		_ = drv.Close(context.Background())
	}()

	st := drv.Status()
	if !st.Up {
		t.Fatal("expected driver.Status().Up == true after Up()")
	}

	dialer := driver.NewDialer(drv)

	t.Run("dial declared upstream", func(t *testing.T) {
		conn, err := dialer.DialTarget(ctx, "tcp", cfg.EchoHost, cfg.EchoPort)
		if err != nil {
			t.Fatalf("dial declared upstream %s:%d failed: %v", cfg.EchoHost, cfg.EchoPort, err)
		}
		defer conn.Close()

		payload := []byte("alcatraz-conformance-ping")
		if _, err := conn.Write(payload); err != nil {
			t.Fatalf("write payload: %v", err)
		}
		got := make([]byte, len(payload))
		if _, err := io.ReadFull(conn, got); err != nil {
			t.Fatalf("read echo: %v", err)
		}
		if string(got) != string(payload) {
			t.Fatalf("echo mismatch: got %q, want %q", string(got), string(payload))
		}
	})

	t.Run("refuse address outside overlay prefixes", func(t *testing.T) {
		outside := cfg.OutsideIP
		if outside == "" {
			outside = "169.254.169.254"
		}
		if _, err := dialer.DialTarget(
			ctx,
			"tcp",
			outside,
			80,
		); !errors.Is(
			err,
			driver.ErrOutsideOverlayPrefixes,
		) {
			t.Fatalf("expected ErrOutsideOverlayPrefixes for %s, got: %v", outside, err)
		}
	})

	if cfg.ScanInboundFn != nil {
		t.Run("no inbound TCP ports open on overlay", func(t *testing.T) {
			if err := cfg.ScanInboundFn(ctx, st.OverlayAddrs); err != nil {
				t.Fatalf("inbound port scan failed: %v", err)
			}
		})
	}

	if drv.Capabilities().Deregister {
		t.Run("deregister removes peer", func(t *testing.T) {
			if err := drv.Deregister(ctx); err != nil {
				t.Fatalf("driver.Deregister failed: %v", err)
			}
		})
	}
}
