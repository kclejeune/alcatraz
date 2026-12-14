package wireguard

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"strconv"
	"strings"
)

// Config holds the wireguard driver-specific configuration block.
type Config struct {
	Addresses []string          `json:"addresses"`
	MTU       int               `json:"mtu,omitempty"`
	Peers     []PeerConfig      `json:"peers"`
	Hosts     map[string]string `json:"hosts,omitempty"`
}

// SecretRef identifies an optional per-peer secret (such as a WireGuard presharedKey).
type SecretRef struct {
	Name string `json:"name"`
	Key  string `json:"key,omitempty"`
}

// PeerConfig describes one WireGuard peer.
type PeerConfig struct {
	PublicKey           string     `json:"publicKey"`
	PresharedKeyRef     *SecretRef `json:"presharedKeyRef,omitempty"`
	Endpoint            string     `json:"endpoint,omitempty"`
	AllowedIPs          []string   `json:"allowedIPs"`
	PersistentKeepalive int        `json:"persistentKeepalive,omitempty"`
}

func Validate(raw json.RawMessage) error {
	_, _, _, err := Parse(raw)
	return err
}

func Parse(
	raw json.RawMessage,
) (*Config, []netip.Addr, []netip.Prefix, error) {
	if len(raw) == 0 {
		return nil, nil, nil, errors.New("wireguard config block is required")
	}
	var cfg Config
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, nil, nil, fmt.Errorf("parse wireguard config: %w", err)
	}

	var errs []error
	if len(cfg.Addresses) == 0 {
		errs = append(errs, errors.New("wireguard.addresses must be non-empty"))
	}
	addrs := make([]netip.Addr, 0, len(cfg.Addresses))
	for _, s := range cfg.Addresses {
		if p, err := netip.ParsePrefix(s); err == nil {
			addrs = append(addrs, p.Addr().Unmap())
		} else if a, err := netip.ParseAddr(s); err == nil {
			addrs = append(addrs, a.Unmap())
		} else {
			errs = append(errs, fmt.Errorf("wireguard.addresses: invalid address %q", s))
		}
	}

	if cfg.MTU < 0 {
		errs = append(errs, fmt.Errorf("wireguard.mtu must be positive, got %d", cfg.MTU))
	}

	if len(cfg.Peers) == 0 {
		errs = append(errs, errors.New("wireguard.peers must be non-empty"))
	}

	var allPrefixes []netip.Prefix
	for i, peer := range cfg.Peers {
		if peer.PresharedKeyRef != nil && strings.TrimSpace(peer.PresharedKeyRef.Name) == "" {
			errs = append(
				errs,
				fmt.Errorf("wireguard.peers[%d].presharedKeyRef.name is required", i),
			)
		}
		if _, err := DecodeKey(peer.PublicKey); err != nil {
			errs = append(errs, fmt.Errorf("wireguard.peers[%d].publicKey: %w", i, err))
		}
		if peer.Endpoint != "" {
			if err := ValidateEndpoint(peer.Endpoint); err != nil {
				errs = append(errs, fmt.Errorf("wireguard.peers[%d].endpoint: %w", i, err))
			}
		}
		if peer.PersistentKeepalive < 0 {
			errs = append(
				errs,
				fmt.Errorf("wireguard.peers[%d].persistentKeepalive must be non-negative", i),
			)
		}
		if len(peer.AllowedIPs) == 0 {
			errs = append(errs, fmt.Errorf("wireguard.peers[%d].allowedIPs must be non-empty", i))
		}
		for _, cidr := range peer.AllowedIPs {
			p, err := netip.ParsePrefix(cidr)
			if err != nil {
				errs = append(
					errs,
					fmt.Errorf("wireguard.peers[%d].allowedIPs: invalid CIDR %q: %w", i, cidr, err),
				)
				continue
			}
			if p.Bits() <= 1 {
				errs = append(
					errs,
					fmt.Errorf(
						"wireguard.peers[%d].allowedIPs: default or split-default route %q is forbidden",
						i,
						cidr,
					),
				)
				continue
			}
			if p.Addr().Is4() && p.Bits() < 8 {
				slog.Warn(
					"wireguard allowedIPs prefix is wider than /8",
					"peer", i,
					"prefix", p.String(),
				)
			}
			allPrefixes = append(allPrefixes, p)
		}
	}

	seenHosts := make(map[string]string, len(cfg.Hosts))
	for host, ipStr := range cfg.Hosts {
		norm := NormalizeHost(host)
		if prev, dup := seenHosts[norm]; dup {
			errs = append(
				errs,
				fmt.Errorf(
					"wireguard.hosts: duplicate normalized hostname %q (%q and %q)",
					norm,
					prev,
					host,
				),
			)
			continue
		}
		seenHosts[norm] = host
		addr, err := netip.ParseAddr(ipStr)
		if err != nil {
			errs = append(
				errs,
				fmt.Errorf("wireguard.hosts[%q]: invalid IP %q: %w", host, ipStr, err),
			)
			continue
		}
		addr = addr.Unmap()
		if !prefixContains(allPrefixes, addr) {
			errs = append(
				errs,
				fmt.Errorf(
					"wireguard.hosts[%q]: address %s is outside all peer allowedIPs",
					host,
					addr.String(),
				),
			)
		}
	}

	if err := errors.Join(errs...); err != nil {
		return nil, nil, nil, err
	}
	return &cfg, addrs, allPrefixes, nil
}

func DecodeKey(b64 string) (string, error) {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return "", fmt.Errorf("invalid base64 key: %w", err)
	}
	if len(raw) != 32 {
		return "", fmt.Errorf("expected 32-byte WireGuard key, got %d bytes", len(raw))
	}
	return hex.EncodeToString(raw), nil
}

func ValidateEndpoint(endpoint string) error {
	if strings.ContainsAny(endpoint, " \t\r\n") {
		return fmt.Errorf("endpoint %q must not contain whitespace or control characters", endpoint)
	}
	host, portStr, err := net.SplitHostPort(endpoint)
	if err != nil {
		return err
	}
	if host == "" {
		return errors.New("endpoint host is empty")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return fmt.Errorf("endpoint port %q must be between 1 and 65535", portStr)
	}
	return nil
}

func prefixContains(prefixes []netip.Prefix, addr netip.Addr) bool {
	for _, p := range prefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

func NormalizeHost(h string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
}
