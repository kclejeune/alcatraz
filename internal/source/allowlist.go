package source

import (
	"fmt"
	"net/netip"
)

// Allowlist matches consumer IP addresses against a set of CIDR prefixes.
type Allowlist struct {
	prefixes []netip.Prefix
}

// ParseAllowlist parses a list of CIDR strings into an Allowlist.
func ParseAllowlist(cidrs []string) (*Allowlist, error) {
	prefixes := make([]netip.Prefix, 0, len(cidrs))
	for _, c := range cidrs {
		p, err := netip.ParsePrefix(c)
		if err != nil {
			return nil, fmt.Errorf("parse source CIDR %q: %w", c, err)
		}
		prefixes = append(prefixes, unmapPrefix(p))
	}
	return &Allowlist{prefixes: prefixes}, nil
}

// unmapPrefix converts an IPv4-mapped IPv6 prefix (::ffff:a.b.c.d/96+n) to its IPv4 form so it
// matches unmapped client addresses.
func unmapPrefix(p netip.Prefix) netip.Prefix {
	if p.Addr().Is4In6() && p.Bits() >= 96 {
		return netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
	}
	return p
}

// Contains reports whether addr (unmapped from IPv4-in-IPv6 if needed) matches any CIDR in the
// allowlist.
func (a *Allowlist) Contains(addr netip.Addr) bool {
	if a == nil || !addr.IsValid() {
		return false
	}
	addr = addr.Unmap()
	for _, p := range a.prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}
