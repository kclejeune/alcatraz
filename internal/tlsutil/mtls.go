package tlsutil

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/kclejeune/alcatraz/api/v1alpha1"
	"github.com/kclejeune/alcatraz/internal/secrets"
)

// MTLSVerifier validates client certificates against a CA bundle and SAN allowlist (dns/uri).
type MTLSVerifier struct {
	pool       *x509.CertPool
	allowedDNS []string
	allowedURI []string
	anyFromCA  bool
}

// NewMTLSVerifier loads the CA bundle from cfg.CARef and prepares SAN allowlist matching.
func NewMTLSVerifier(
	resolver secrets.Resolver,
	cfg *v1alpha1.MTLSAuthConfig,
) (*MTLSVerifier, error) {
	if cfg == nil {
		return nil, errors.New("mtls config is nil")
	}
	caPEM, err := resolver.Resolve(cfg.CARef)
	if err != nil {
		return nil, fmt.Errorf("load mTLS CA %q: %w", cfg.CARef.Name, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("parse mTLS CA %q: no valid PEM certificates found", cfg.CARef.Name)
	}
	v := &MTLSVerifier{
		pool:      pool,
		anyFromCA: cfg.AnyFromCA,
	}
	if cfg.AllowedSANs != nil {
		for _, d := range cfg.AllowedSANs.DNS {
			if s := strings.ToLower(strings.TrimSpace(d)); s != "" {
				v.allowedDNS = append(v.allowedDNS, s)
			}
		}
		for _, u := range cfg.AllowedSANs.URI {
			if s := strings.TrimSpace(u); s != "" {
				v.allowedURI = append(v.allowedURI, s)
			}
		}
	}
	return v, nil
}

// ApplyToTLSConfig configures a server tls.Config to require and verify client certificates.
func (v *MTLSVerifier) ApplyToTLSConfig(tc *tls.Config) {
	tc.ClientCAs = v.pool
	tc.ClientAuth = tls.RequireAndVerifyClientCert
}

// VerifyState validates a TLS connection's client certificate against this verifier's own CA pool
// and SAN allowlist, returning the authenticated identity string for audit logging.
func (v *MTLSVerifier) VerifyState(state *tls.ConnectionState) (string, error) {
	if state == nil || len(state.PeerCertificates) == 0 {
		return "", errors.New("missing client certificate")
	}
	leaf := state.PeerCertificates[0]
	intermediates := x509.NewCertPool()
	for _, cert := range state.PeerCertificates[1:] {
		intermediates.AddCert(cert)
	}
	if _, err := leaf.Verify(x509.VerifyOptions{
		Roots:         v.pool,
		Intermediates: intermediates,
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}); err != nil {
		return "", fmt.Errorf("client certificate not trusted by route CA: %w", err)
	}

	if v.anyFromCA {
		if len(leaf.URIs) > 0 {
			return leaf.URIs[0].String(), nil
		}
		if len(leaf.DNSNames) > 0 {
			return leaf.DNSNames[0], nil
		}
		return leaf.Subject.String(), nil
	}

	// Match strictly on SANs (DNS and URI), never Subject CN.
	for _, dns := range leaf.DNSNames {
		if slices.Contains(v.allowedDNS, strings.ToLower(dns)) {
			return "dns:" + dns, nil
		}
	}
	for _, uri := range leaf.URIs {
		if slices.Contains(v.allowedURI, uri.String()) {
			return uri.String(), nil
		}
	}
	return "", errors.New("client certificate has no allowed DNS or URI SAN")
}

// LoadCAPool loads a PEM CA bundle from a SecretRef (or returns nil for system roots).
func LoadCAPool(resolver secrets.Resolver, ref *v1alpha1.SecretRef) (*x509.CertPool, error) {
	if ref == nil {
		return nil, nil
	}
	caPEM, err := resolver.Resolve(*ref)
	if err != nil {
		return nil, fmt.Errorf("load upstream CA %q: %w", ref.Name, err)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("parse upstream CA %q: no valid PEM certificates found", ref.Name)
	}
	return pool, nil
}
