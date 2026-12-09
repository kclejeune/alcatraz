package secrets

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/kclejeune/alcatraz/api/v1alpha1"
)

// Resolver reads single-value secrets referenced in a Cell spec.
type Resolver interface {
	Resolve(ref v1alpha1.SecretRef) ([]byte, error)
}

// FileResolver reads secrets from a directory (e.g. $CREDENTIALS_DIRECTORY, /run/secrets, or
// --secrets-dir).
// A SecretRef resolves to <dir>/<name> when key is empty, or <dir>/<name>.<key> when key is set
// (falling back to <dir>/<name> if <dir>/<name>.<key> does not exist and <dir>/<name> does).
type FileResolver struct {
	dir string
}

// NewFileResolver constructs a FileResolver rooted at dir.
// If dir is empty, it checks $CREDENTIALS_DIRECTORY and falls back to /run/secrets.
func NewFileResolver(dir string) *FileResolver {
	if dir == "" {
		if env := os.Getenv("CREDENTIALS_DIRECTORY"); env != "" {
			dir = env
		} else {
			dir = "/run/secrets"
		}
	}
	return &FileResolver{dir: dir}
}

// Resolve reads the referenced secret file and trims trailing newlines.
func (r *FileResolver) Resolve(ref v1alpha1.SecretRef) ([]byte, error) {
	if err := validateSegment("name", ref.Name); err != nil {
		return nil, err
	}
	if ref.Key != "" {
		if err := validateSegment("key", ref.Key); err != nil {
			return nil, err
		}
	}

	candidates := []string{filepath.Join(r.dir, ref.Name)}
	if ref.Key != "" {
		candidates = []string{
			filepath.Join(r.dir, ref.Name+"."+ref.Key),
			filepath.Join(r.dir, ref.Name),
		}
	}

	var lastErr error
	for _, p := range candidates {
		data, err := os.ReadFile(p)
		if err == nil {
			return bytes.TrimRight(data, "\r\n"), nil
		}
		lastErr = err
		if !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("read secret %q from %q: %w", ref.Name, p, err)
		}
	}
	return nil, fmt.Errorf("secret %q not found in %q: %w", ref.Name, r.dir, lastErr)
}

func validateSegment(field, val string) error {
	if strings.TrimSpace(val) == "" || val == "." {
		return fmt.Errorf("secret %s %q is invalid", field, val)
	}
	if strings.ContainsAny(val, "/\\\x00") || strings.Contains(val, "..") {
		return fmt.Errorf("secret %s %q contains invalid path characters", field, val)
	}
	return nil
}
