package proxy

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/caddyserver/certmagic"

	"github.com/kclejeune/alcatraz/api/v1alpha1"
)

// NewACMETLSConfig creates a TLS config backed by Caddy's certmagic (TLS-ALPN-01) with strict
// host allowlisting and on-disk certificate caching. The returned stop function stops certmagic's
// background cache maintenance goroutines and is safe to call multiple times.
func NewACMETLSConfig(
	cfg *v1alpha1.ACMEConfig,
	defaultCacheDir string,
) (*tls.Config, func(), error) {
	if cfg == nil || !cfg.Enabled {
		return nil, nil, errors.New("acme config is not enabled")
	}
	allowed := make(map[string]struct{}, len(cfg.Hosts))
	for _, h := range cfg.Hosts {
		h = strings.ToLower(strings.TrimSpace(h))
		if h != "" {
			allowed[h] = struct{}{}
		}
	}
	if len(allowed) == 0 {
		return nil, nil, errors.New("acme.hosts must be non-empty")
	}

	cacheDir := strings.TrimSpace(cfg.CacheDir)
	if cacheDir == "" {
		if defaultCacheDir == "" {
			return nil, nil, errors.New("acme requires cacheDir or --state-dir")
		}
		cacheDir = filepath.Join(defaultCacheDir, "acme")
	}
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		return nil, nil, fmt.Errorf("create acme cache dir: %w", err)
	}

	storage := &certmagic.FileStorage{Path: cacheDir}
	template := certmagic.Config{
		Storage: storage,
		OnDemand: &certmagic.OnDemandConfig{
			DecisionFunc: func(_ context.Context, name string) error {
				if _, ok := allowed[strings.ToLower(strings.TrimSpace(name))]; !ok {
					return fmt.Errorf("host %q not in acme.hosts allowlist", name)
				}
				return nil
			},
		},
	}

	var magic *certmagic.Config
	cache := certmagic.NewCache(certmagic.CacheOptions{
		GetConfigForCert: func(_ certmagic.Certificate) (*certmagic.Config, error) {
			return magic, nil
		},
	})
	magic = certmagic.New(cache, template)

	ca := strings.TrimSpace(cfg.DirectoryURL)
	if ca == "" {
		ca = certmagic.LetsEncryptProductionCA
	}
	issuer := certmagic.NewACMEIssuer(magic, certmagic.ACMEIssuer{
		CA:                   ca,
		Email:                strings.TrimSpace(cfg.Email),
		Agreed:               true,
		DisableHTTPChallenge: true,
	})
	magic.Issuers = []certmagic.Issuer{issuer}

	var stopOnce sync.Once
	stop := func() {
		stopOnce.Do(cache.Stop)
	}

	tlsCfg := magic.TLSConfig()
	tlsCfg.MinVersion = tls.VersionTLS12
	hasH2, hasHTTP11 := false, false
	for _, p := range tlsCfg.NextProtos {
		if p == "h2" {
			hasH2 = true
		}
		if p == "http/1.1" {
			hasHTTP11 = true
		}
	}
	var protos []string
	if !hasH2 {
		protos = append(protos, "h2")
	}
	if !hasHTTP11 {
		protos = append(protos, "http/1.1")
	}
	tlsCfg.NextProtos = append(protos, tlsCfg.NextProtos...)
	return tlsCfg, stop, nil
}
