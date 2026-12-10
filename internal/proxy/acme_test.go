package proxy

import (
	"crypto/tls"
	"testing"

	"github.com/kclejeune/alcatraz/api/v1alpha1"
)

func TestNewACMETLSConfig_ValidationAndHostAllowlist(t *testing.T) {
	if _, _, err := NewACMETLSConfig(nil, t.TempDir()); err == nil {
		t.Fatal("expected error for nil acme config")
	}
	if _, _, err := NewACMETLSConfig(&v1alpha1.ACMEConfig{Enabled: true}, t.TempDir()); err == nil {
		t.Fatal("expected error for empty acme.hosts")
	}

	tlsCfg, stop, err := NewACMETLSConfig(&v1alpha1.ACMEConfig{
		Enabled:      true,
		Email:        "ops@example.com",
		Hosts:        []string{"app.example.com"},
		DirectoryURL: "https://acme-staging-v02.api.letsencrypt.org/directory",
	}, t.TempDir())
	if err != nil {
		t.Fatalf("NewACMETLSConfig: %v", err)
	}
	defer stop()

	if tlsCfg.MinVersion != tls.VersionTLS12 {
		t.Fatalf("expected MinVersion TLS 1.2, got %#x", tlsCfg.MinVersion)
	}
	if tlsCfg.GetCertificate == nil {
		t.Fatal("expected GetCertificate callback")
	}
	// Unlisted SNI must be rejected by the OnDemand DecisionFunc without contacting ACME.
	_, err = tlsCfg.GetCertificate(&tls.ClientHelloInfo{ServerName: "evil.example.net"})
	if err == nil {
		t.Fatal("expected unlisted SNI to be rejected")
	}
}
