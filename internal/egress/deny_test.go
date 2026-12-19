package egress

import (
	"context"
	"net"
	"strings"
	"testing"
)

func TestProbeEgress_DetectsReachableCanary(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen canary: %v", err)
	}
	defer ln.Close()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()

	err = ProbeEgress(context.Background(), []string{ln.Addr().String()})
	if err == nil || !strings.Contains(err.Error(), ln.Addr().String()) {
		t.Fatalf("expected ProbeEgress to fail for reachable canary %s, got %v", ln.Addr(), err)
	}

	// Invalid canary format must fail fast.
	for _, bad := range []string{"not-a-hostport", "10.0.0.1:https", "10.0.0.1:0", ":443"} {
		if err := ProbeEgress(context.Background(), []string{bad}); err == nil ||
			!strings.Contains(err.Error(), "invalid egress canary target") {
			t.Fatalf("expected invalid canary target error for %q, got %v", bad, err)
		}
	}
}
