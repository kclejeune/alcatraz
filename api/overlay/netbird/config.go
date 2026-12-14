package netbird

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
)

// Config holds the netbird driver-specific configuration block.
type Config struct {
	ManagementURL string            `json:"managementURL,omitempty"`
	DeviceName    string            `json:"deviceName,omitempty"`
	Hosts         map[string]string `json:"hosts,omitempty"`
}

func Parse(raw json.RawMessage) (*Config, error) {
	var cfg Config
	if len(raw) > 0 {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&cfg); err != nil {
			return nil, fmt.Errorf("parse netbird config: %w", err)
		}
	}
	return &cfg, nil
}

func Validate(raw json.RawMessage) error {
	cfg, err := Parse(raw)
	if err != nil {
		return err
	}
	for host, ipStr := range cfg.Hosts {
		addr, err := netip.ParseAddr(ipStr)
		if err != nil {
			return fmt.Errorf("netbird.hosts[%q]: invalid IP %q: %w", host, ipStr, err)
		}
		if !Prefixes[0].Contains(addr.Unmap()) {
			return fmt.Errorf(
				"netbird.hosts[%q]: address %s is outside NetBird overlay prefix %s",
				host,
				addr.String(),
				Prefixes[0].String(),
			)
		}
	}
	return nil
}

var Prefixes = []netip.Prefix{
	netip.MustParsePrefix("100.64.0.0/10"),
}
