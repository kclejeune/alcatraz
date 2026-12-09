package driver_test

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"
	"testing"

	"github.com/kclejeune/alcatraz/internal/driver"
)

type fakeDriver struct {
	prefixes []netip.Prefix
	resolved map[string][]netip.Addr
	dialed   []string
}

func (f *fakeDriver) Name() string                     { return "fake" }
func (f *fakeDriver) Class() driver.Class              { return driver.Userspace }
func (f *fakeDriver) Capabilities() driver.Caps        { return driver.Caps{} }
func (f *fakeDriver) Validate(_ json.RawMessage) error { return nil }

func (f *fakeDriver) Up(
	_ context.Context,
	_ json.RawMessage,
	_ driver.Credentials,
	_ driver.StateStore,
) error {
	return nil
}
func (f *fakeDriver) Prefixes() []netip.Prefix { return f.prefixes }
func (f *fakeDriver) Status() driver.Status    { return driver.Status{Up: true} }
func (f *fakeDriver) Close(_ context.Context) error {
	return nil
}

func (f *fakeDriver) Deregister(_ context.Context) error {
	return nil
}

func (f *fakeDriver) Resolve(_ context.Context, host string) ([]netip.Addr, error) {
	addrs, ok := f.resolved[host]
	if !ok {
		return nil, errors.New("not found")
	}
	return addrs, nil
}

func (f *fakeDriver) Dial(_ context.Context, _, addr string) (net.Conn, error) {
	f.dialed = append(f.dialed, addr)
	c1, c2 := net.Pipe()
	_ = c2.Close()
	return c1, nil
}

func TestDialer_PrefixEnforcement(t *testing.T) {
	fd := &fakeDriver{
		prefixes: []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10")},
		resolved: map[string][]netip.Addr{
			"good.ts.net": {netip.MustParseAddr("100.100.1.5")},
			"evil.ts.net": {netip.MustParseAddr("192.168.1.10")},
			"mixed.ts.net": {
				netip.MustParseAddr("100.100.1.5"),
				netip.MustParseAddr("169.254.169.254"),
			},
		},
	}
	d := driver.NewDialer(fd)

	conn, err := d.DialTarget(context.Background(), "tcp", "good.ts.net", 443)
	if err != nil {
		t.Fatalf("expected allowed host to dial, got: %v", err)
	}
	_ = conn.Close()

	if _, err := d.DialTarget(
		context.Background(),
		"tcp",
		"evil.ts.net",
		80,
	); !errors.Is(
		err,
		driver.ErrOutsideOverlayPrefixes,
	) {
		t.Fatalf("expected ErrOutsideOverlayPrefixes for evil.ts.net, got: %v", err)
	}
	if _, err := d.DialTarget(
		context.Background(),
		"tcp",
		"mixed.ts.net",
		80,
	); !errors.Is(
		err,
		driver.ErrOutsideOverlayPrefixes,
	) {
		t.Fatalf("expected ErrOutsideOverlayPrefixes for mixed.ts.net, got: %v", err)
	}
	if _, err := d.DialTarget(
		context.Background(),
		"tcp",
		"192.168.1.1",
		22,
	); !errors.Is(
		err,
		driver.ErrOutsideOverlayPrefixes,
	) {
		t.Fatalf("expected ErrOutsideOverlayPrefixes for literal LAN IP, got: %v", err)
	}
}

func TestFileStore_RoundTrip(t *testing.T) {
	store, err := driver.NewFileStore(t.TempDir())
	if err != nil {
		t.Fatalf("NewFileStore: %v", err)
	}
	if _, err := store.Get("missing"); !errors.Is(err, driver.ErrStateNotFound) {
		t.Fatalf("expected ErrStateNotFound, got: %v", err)
	}
	if err := store.Set("node/key:1", []byte("secret-state")); err != nil {
		t.Fatalf("Set: %v", err)
	}
	got, err := store.Get("node/key:1")
	if err != nil {
		t.Fatalf("Get: %v", err)
	}
	if string(got) != "secret-state" {
		t.Fatalf("unexpected value: %q", string(got))
	}
	if err := store.Delete("node/key:1"); err != nil {
		t.Fatalf("Delete: %v", err)
	}
	if _, err := store.Get("node/key:1"); !errors.Is(err, driver.ErrStateNotFound) {
		t.Fatalf("expected ErrStateNotFound after delete, got: %v", err)
	}
}
