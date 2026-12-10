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
		if p.Addr().Is4In6() && p.Bits() >= 96 {
			p = netip.PrefixFrom(p.Addr().Unmap(), p.Bits()-96)
		}
		prefixes = append(prefixes, p)
	}
	return &Allowlist{prefixes: prefixes}, nil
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
