package v1alpha1

import (
	"fmt"
	"os"

	"sigs.k8s.io/yaml"
)

// ParseYAML decodes a YAML (or JSON) Cell manifest and runs Validate.
func ParseYAML(data []byte) (*Cell, error) {
	var cell Cell
	if err := yaml.UnmarshalStrict(data, &cell); err != nil {
		return nil, fmt.Errorf("parse cell config: %w", err)
	}
	if err := cell.Validate(); err != nil {
		return nil, fmt.Errorf("invalid cell config: %w", err)
	}
	return &cell, nil
}

// LoadFile reads, parses, and validates a Cell manifest from disk.
func LoadFile(path string) (*Cell, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read cell config %q: %w", path, err)
	}
	return ParseYAML(data)
}
