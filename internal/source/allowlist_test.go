package source_test

import (
	"net/netip"
	"testing"

	"github.com/kclejeune/alcatraz/internal/source"
)

func TestAllowlist(t *testing.T) {
	a, err := source.ParseAllowlist([]string{"192.168.10.0/24", "fd00:10::/64"})
	if err != nil {
		t.Fatalf("ParseAllowlist: %v", err)
	}
	if !a.Contains(netip.MustParseAddr("192.168.10.42")) {
		t.Fatal("expected 192.168.10.42 to match")
	}
	if !a.Contains(netip.MustParseAddr("::ffff:192.168.10.42")) {
		t.Fatal("expected IPv4-mapped IPv6 address to match")
	}
	if a.Contains(netip.MustParseAddr("192.168.11.1")) {
		t.Fatal("expected 192.168.11.1 to be rejected")
	}
	if !a.Contains(netip.MustParseAddr("fd00:10::1")) {
		t.Fatal("expected fd00:10::1 to match")
	}
}
