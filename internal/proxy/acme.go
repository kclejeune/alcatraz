package proxy

import (
	"crypto/tls"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/acme"
	"golang.org/x/crypto/acme/autocert"

	"github.com/kclejeune/alcatraz/api/v1alpha1"
)

// NewACMETLSConfig creates a TLS config backed by ACME (TLS-ALPN-01) with strict host allowlisting
// and on-disk certificate caching.
func NewACMETLSConfig(cfg *v1alpha1.ACMEConfig, defaultCacheDir string) (*tls.Config, error) {
	if cfg == nil || !cfg.Enabled {
		return nil, errors.New("acme config is not enabled")
	}
	hosts := make([]string, 0, len(cfg.Hosts))
	for _, h := range cfg.Hosts {
		h = strings.ToLower(strings.TrimSpace(h))
		if h != "" {
			hosts = append(hosts, h)
		}
	}
	if len(hosts) == 0 {
		return nil, errors.New("acme.hosts must be non-empty")
	}

	cacheDir := strings.TrimSpace(cfg.CacheDir)
	if cacheDir == "" {
		if defaultCacheDir == "" {
			return nil, errors.New("acme requires cacheDir or --state-dir")
		}
		cacheDir = filepath.Join(defaultCacheDir, "acme")
	}
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		return nil, fmt.Errorf("create acme cache dir: %w", err)
	}

	mgr := &autocert.Manager{
		Prompt:     autocert.AcceptTOS,
		Email:      strings.TrimSpace(cfg.Email),
		HostPolicy: autocert.HostWhitelist(hosts...),
		Cache:      autocert.DirCache(cacheDir),
	}
	if dir := strings.TrimSpace(cfg.DirectoryURL); dir != "" {
		mgr.Client = &acme.Client{DirectoryURL: dir}
	}

	tlsCfg := mgr.TLSConfig()
	tlsCfg.MinVersion = tls.VersionTLS12
	return tlsCfg, nil
}
