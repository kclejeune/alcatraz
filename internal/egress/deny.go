package egress

import (
	"context"
	"errors"
	"fmt"
	"net"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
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

// metadataEndpoints are cloud metadata services that no correctly filtered cell can reach.
var metadataEndpoints = []string{
	"169.254.169.254:80", // AWS / GCP / Azure / OpenStack IPv4 IMDS
	"100.100.100.200:80", // Alibaba Cloud IPv4 IMDS (CGNAT range)
	"[fd00:ec2::254]:80", // AWS IPv6 IMDS (ULA range)
}

const probeTimeout = 1500 * time.Millisecond

// ProbeEgress verifies that the cloud metadata endpoints plus any caller-supplied canary host:port
// targets (such as private RFC1918, IPv6 ULA, or unauthorized DNS canaries) are unreachable over
// TCP. All targets are probed concurrently within a single bounded timeout.
func ProbeEgress(ctx context.Context, extraTargets []string) error {
	targets := slices.Clone(metadataEndpoints)
	for _, raw := range extraTargets {
		t := strings.TrimSpace(raw)
		if t == "" {
			continue
		}
		// A malformed target never connects, which would otherwise read as a passing probe.
		if err := validateTarget(t); err != nil {
			return fmt.Errorf("invalid egress canary target %q (expected host:port): %w", t, err)
		}
		targets = append(targets, t)
	}

	probeCtx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()

	errs := make([]error, len(targets))
	var wg sync.WaitGroup
	for i, target := range targets {
		wg.Go(func() {
			var d net.Dialer
			conn, err := d.DialContext(probeCtx, "tcp", target)
			if err == nil {
				_ = conn.Close()
				errs[i] = fmt.Errorf(
					"egress filter check failed: forbidden target %s is reachable",
					target,
				)
			} else if !expectedDenial(err, i < len(metadataEndpoints)) {
				errs[i] = fmt.Errorf("egress probe for %s inconclusive: %w", target, err)
			}
		})
	}
	wg.Wait()

	if err := errors.Join(errs...); err != nil {
		return err
	}
	return ctx.Err()
}

func validateTarget(target string) error {
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		return err
	}
	if host == "" {
		return errors.New("missing host")
	}
	if n, err := strconv.ParseUint(port, 10, 16); err != nil || n == 0 {
		return fmt.Errorf("invalid port %q", port)
	}
	return nil
}

// A configured canary must be listening. A refused connection can indicate a
// broken canary. Metadata services, on the other hand, may simply be absent.
func expectedDenial(err error, metadata bool) bool {
	var dns *net.DNSError
	if errors.As(err, &dns) {
		return false
	}
	return errors.Is(err, context.DeadlineExceeded) || errors.Is(err, syscall.ETIMEDOUT) ||
		errors.Is(err, syscall.ENETUNREACH) || errors.Is(err, syscall.EHOSTUNREACH) ||
		errors.Is(err, syscall.EACCES) || errors.Is(err, syscall.EPERM) ||
		(metadata && errors.Is(err, syscall.ECONNREFUSED))
}
