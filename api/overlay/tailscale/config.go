package tailscale

import (
	"bytes"
	"encoding/json"
	"fmt"
	"strings"
)

// Config holds the tailscale driver-specific configuration block.
type Config struct {
	ControlURL string   `json:"controlURL,omitempty"`
	Hostname   string   `json:"hostname,omitempty"`
	Tags       []string `json:"tags,omitempty"`
}

func Parse(raw json.RawMessage) (*Config, error) {
	var cfg Config
	if len(raw) > 0 {
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if err := dec.Decode(&cfg); err != nil {
			return nil, fmt.Errorf("parse tailscale config: %w", err)
		}
	}
	return &cfg, nil
}

func Validate(raw json.RawMessage) error {
	cfg, err := Parse(raw)
	if err != nil {
		return err
	}
	for _, tag := range cfg.Tags {
		if !strings.HasPrefix(tag, "tag:") {
			return fmt.Errorf("tailscale tag %q must start with \"tag:\"", tag)
		}
	}
	return nil
}
