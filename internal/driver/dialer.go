package driver

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
)

// ErrOutsideOverlayPrefixes is returned when a target IP is not inside the driver's Prefixes().
var ErrOutsideOverlayPrefixes = errors.New("resolved address is outside overlay prefixes")

// Dialer wraps a Driver and enforces that every outbound connection goes only to
// addresses inside the driver's declared overlay prefixes, using only overlay DNS.
type Dialer struct {
	drv Driver
}

// NewDialer constructs a prefix-enforcing Dialer around drv.
func NewDialer(drv Driver) *Dialer {
	return &Dialer{drv: drv}
}

// DialTarget resolves host (via overlay DNS only if not an IP literal), verifies the address
// falls inside drv.Prefixes(), and dials host:port through the overlay driver.
func (d *Dialer) DialTarget(
	ctx context.Context,
	network, host string,
	port int,
) (net.Conn, error) {
	prefixes := d.drv.Prefixes()
	if len(prefixes) == 0 {
		return nil, fmt.Errorf("driver %q reported no overlay prefixes", d.drv.Name())
	}

	var addrs []netip.Addr
	if ip, err := netip.ParseAddr(host); err == nil {
		addrs = []netip.Addr{ip.Unmap()}
	} else {
		resolved, err := d.drv.Resolve(ctx, host)
		if err != nil {
			return nil, fmt.Errorf("resolve %q via overlay %q: %w", host, d.drv.Name(), err)
		}
		if len(resolved) == 0 {
			return nil, fmt.Errorf(
				"resolve %q via overlay %q: no addresses returned",
				host,
				d.drv.Name(),
			)
		}
		addrs = resolved
	}

	var allowed []netip.Addr
	for _, a := range addrs {
		a = a.Unmap()
		if containsAddr(prefixes, a) {
			allowed = append(allowed, a)
		} else {
			return nil, fmt.Errorf(
				"refusing to dial %q (%s): %w",
				host,
				a.String(),
				ErrOutsideOverlayPrefixes,
			)
		}
	}

	var lastErr error
	portStr := strconv.Itoa(port)
	for _, a := range allowed {
		conn, err := d.drv.Dial(ctx, network, net.JoinHostPort(a.String(), portStr))
		if err == nil {
			return conn, nil
		}
		lastErr = err
	}
	return nil, fmt.Errorf("dial %s:%d via overlay %q: %w", host, port, d.drv.Name(), lastErr)
}

func containsAddr(prefixes []netip.Prefix, addr netip.Addr) bool {
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}
