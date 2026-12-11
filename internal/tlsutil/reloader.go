package tlsutil

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"github.com/kclejeune/alcatraz/api/v1alpha1"
	"github.com/kclejeune/alcatraz/internal/secrets"
)

// CertInfo summarizes the leaf X.509 certificate currently loaded by a CertReloader.
type CertInfo struct {
	Subject  string    `json:"subject,omitempty"`
	Issuer   string    `json:"issuer,omitempty"`
	NotAfter time.Time `json:"notAfter"`
	DNSNames []string  `json:"dnsNames,omitempty"`
}

// CertReloader caches a TLS certificate loaded from certRef + keyRef and reloads it
// automatically on SIGHUP or when the underlying secret bytes change.
type CertReloader struct {
	resolver secrets.Resolver
	certRef  v1alpha1.SecretRef
	keyRef   v1alpha1.SecretRef
	logger   *slog.Logger

	reloadMu sync.Mutex
	mu       sync.RWMutex
	cert     *tls.Certificate
	info     *CertInfo
	certHash [sha256.Size]byte
	keyHash  [sha256.Size]byte
}

// NewCertReloader loads the initial certificate pair and returns a CertReloader.
func NewCertReloader(
	resolver secrets.Resolver,
	certRef, keyRef v1alpha1.SecretRef,
	logger *slog.Logger,
) (*CertReloader, error) {
	if logger == nil {
		logger = slog.Default()
	}
	r := &CertReloader{
		resolver: resolver,
		certRef:  certRef,
		keyRef:   keyRef,
		logger:   logger,
	}
	if err := r.Reload(); err != nil {
		return nil, err
	}
	return r, nil
}

// Reload re-reads the certificate and key from the secret resolver.
func (r *CertReloader) Reload() error {
	r.reloadMu.Lock()
	defer r.reloadMu.Unlock()

	certPEM, err := r.resolver.Resolve(r.certRef)
	if err != nil {
		return fmt.Errorf("load TLS cert %q: %w", r.certRef.Name, err)
	}
	keyPEM, err := r.resolver.Resolve(r.keyRef)
	if err != nil {
		return fmt.Errorf("load TLS key %q: %w", r.keyRef.Name, err)
	}

	cHash := sha256.Sum256(certPEM)
	kHash := sha256.Sum256(keyPEM)

	r.mu.RLock()
	unchanged := r.cert != nil && r.certHash == cHash && r.keyHash == kHash
	r.mu.RUnlock()
	if unchanged {
		return nil
	}

	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return fmt.Errorf("parse TLS keypair (%q, %q): %w", r.certRef.Name, r.keyRef.Name, err)
	}
	var info *CertInfo
	if len(pair.Certificate) > 0 {
		if leaf, pErr := x509.ParseCertificate(pair.Certificate[0]); pErr == nil {
			info = &CertInfo{
				Subject:  leaf.Subject.CommonName,
				Issuer:   leaf.Issuer.CommonName,
				NotAfter: leaf.NotAfter,
				DNSNames: append([]string(nil), leaf.DNSNames...),
			}
		}
	}

	r.mu.Lock()
	r.cert = &pair
	r.info = info
	r.certHash = cHash
	r.keyHash = kHash
	r.mu.Unlock()
	return nil
}

// CertInfo returns metadata about the currently loaded leaf certificate, if available.
func (r *CertReloader) CertInfo() *CertInfo {
	if r == nil {
		return nil
	}
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.info == nil {
		return nil
	}
	cp := *r.info
	cp.DNSNames = append([]string(nil), r.info.DNSNames...)
	return &cp
}

// GetCertificate satisfies tls.Config.GetCertificate.
func (r *CertReloader) GetCertificate(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.cert, nil
}

// GetClientCertificate satisfies tls.Config.GetClientCertificate.
func (r *CertReloader) GetClientCertificate(
	_ *tls.CertificateRequestInfo,
) (*tls.Certificate, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.cert, nil
}

// Watch reloads the certificate on SIGHUP and on periodic file checks until ctx is cancelled.
func (r *CertReloader) Watch(ctx context.Context) {
	sighup := make(chan os.Signal, 1)
	signal.Notify(sighup, syscall.SIGHUP)
	defer signal.Stop(sighup)

	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-sighup:
			if err := r.Reload(); err != nil {
				r.logger.Warn("failed to reload TLS certificate on SIGHUP", "error", err)
			} else {
				r.logger.Info("reloaded TLS certificate on SIGHUP", "cert", r.certRef.Name)
			}
		case <-ticker.C:
			if err := r.Reload(); err != nil {
				r.logger.Warn("failed to reload TLS certificate on file poll", "error", err)
			}
		}
	}
}
