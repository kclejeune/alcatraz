package egress

import (
	"context"
	"fmt"
	"net"
	"time"
)

// DeniedPrefixes is the canonical list of private, link-local, CGNAT, and metadata
// address ranges that every deployment target must deny for cell egress.
var DeniedPrefixes = []string{
	"169.254.0.0/16", // IPv4 link-local & cloud metadata
	"10.0.0.0/8",     // RFC 1918
	"172.16.0.0/12",  // RFC 1918
	"192.168.0.0/16", // RFC 1918
	"100.64.0.0/10",  // RFC 6598 CGNAT
	"fe80::/10",      // IPv6 link-local
	"fc00::/7",       // IPv6 unique local
}

const metadataEndpoint = "169.254.169.254:80"

// ProbeMetadata verifies that the cloud metadata endpoint is unreachable.
// It returns an error if a TCP connection succeeds.
func ProbeMetadata(ctx context.Context) error {
	probeCtx, cancel := context.WithTimeout(ctx, 1500*time.Millisecond)
	defer cancel()
	var d net.Dialer
	conn, err := d.DialContext(probeCtx, "tcp", metadataEndpoint)
	if err == nil {
		_ = conn.Close()
		return fmt.Errorf(
			"egress filter check failed: metadata endpoint %s is reachable",
			metadataEndpoint,
		)
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return nil
}
