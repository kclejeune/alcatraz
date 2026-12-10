package proxy_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/quic-go/quic-go/http3"

	"github.com/kclejeune/alcatraz/api/v1alpha1"
	"github.com/kclejeune/alcatraz/internal/audit"
	"github.com/kclejeune/alcatraz/internal/driver"
	"github.com/kclejeune/alcatraz/internal/proxy"
	"github.com/kclejeune/alcatraz/internal/secrets"
)

type localForwardDriver struct {
	targetAddr string
}

func (d *localForwardDriver) Name() string                     { return "local" }
func (d *localForwardDriver) Class() driver.Class              { return driver.Userspace }
func (d *localForwardDriver) Capabilities() driver.Caps        { return driver.Caps{} }
func (d *localForwardDriver) Validate(_ json.RawMessage) error { return nil }

func (d *localForwardDriver) Up(
	_ context.Context,
	_ json.RawMessage,
	_ driver.Credentials,
	_ driver.StateStore,
) error {
	return nil
}

func (d *localForwardDriver) Resolve(_ context.Context, _ string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr("100.64.0.20")}, nil
}

func (d *localForwardDriver) Prefixes() []netip.Prefix {
	return []netip.Prefix{netip.MustParsePrefix("100.64.0.0/10")}
}
func (d *localForwardDriver) Status() driver.Status         { return driver.Status{Up: true} }
func (d *localForwardDriver) Close(_ context.Context) error { return nil }
func (d *localForwardDriver) Deregister(_ context.Context) error {
	return nil
}

func (d *localForwardDriver) Dial(ctx context.Context, network, _ string) (net.Conn, error) {
	var dialer net.Dialer
	return dialer.DialContext(ctx, network, d.targetAddr)
}

func generateSelfSignedCert(t *testing.T, dnsName string) (certPEM, keyPEM []byte) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: dnsName},
		DNSNames:     []string{dnsName},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		t.Fatal(err)
	}
	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
}

func TestL7Route_HTTPSAndSecretFreeAuditLog(t *testing.T) {
	// Upstream HTTP server echoing injected header & checking stripped headers.
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upLn.Close()

	upSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("X-Alcatraz-Token") != "" {
				http.Error(w, "inbound token leaked", http.StatusInternalServerError)
				return
			}
			_, _ = w.Write([]byte("auth=" + r.Header.Get("X-Upstream-Key")))
		}),
	}
	go func() { _ = upSrv.Serve(upLn) }()
	defer upSrv.Close()

	secDir := t.TempDir()
	certPEM, keyPEM := generateSelfSignedCert(t, "cell.local")
	_ = os.WriteFile(filepath.Join(secDir, "cell.crt"), certPEM, 0o600)
	_ = os.WriteFile(filepath.Join(secDir, "cell.key"), keyPEM, 0o600)
	_ = os.WriteFile(filepath.Join(secDir, "in-tok"), []byte("top-secret-inbound-token"), 0o600)
	_ = os.WriteFile(filepath.Join(secDir, "up-tok"), []byte("top-secret-upstream-key"), 0o600)

	var auditBuf bytes.Buffer
	auditor := audit.NewLogger(&auditBuf)

	route := v1alpha1.RouteSpec{
		Name: "api",
		Listen: v1alpha1.RouteListenSpec{
			Port:     0,
			Protocol: v1alpha1.ProtocolHTTPS,
			TLS: &v1alpha1.ListenerTLSConfig{
				CertRef: v1alpha1.SecretRef{Name: "cell.crt"},
				KeyRef:  v1alpha1.SecretRef{Name: "cell.key"},
			},
		},
		Upstream: v1alpha1.UpstreamSpec{Host: "100.64.0.20", Port: 80},
		Auth: v1alpha1.RouteAuthSpec{
			Inbound: v1alpha1.InboundAuthSpec{
				Mode: v1alpha1.InboundAuthToken,
				Token: &v1alpha1.TokenAuthConfig{
					Header: "X-Alcatraz-Token",
					Tokens: []v1alpha1.NamedToken{
						{Name: "ci-runner", SecretRef: v1alpha1.SecretRef{Name: "in-tok"}},
					},
				},
			},
			Upstream: &v1alpha1.UpstreamAuthSpec{
				Mode: v1alpha1.UpstreamAuthInjectHeader,
				InjectHeader: &v1alpha1.InjectHeaderConfig{
					Header:    "X-Upstream-Key",
					SecretRef: v1alpha1.SecretRef{Name: "up-tok"},
				},
			},
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	drv := &localForwardDriver{targetAddr: upLn.Addr().String()}
	l7, err := proxy.NewL7Route(
		"test-cell",
		route,
		"127.0.0.1",
		"",
		&v1alpha1.SourcePolicy{CIDRs: []string{"127.0.0.1/32"}},
		driver.NewDialer(drv),
		secrets.NewFileResolver(secDir),
		auditor,
		nil,
		nil,
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	addr, err := l7.Listen(ctx)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = l7.Serve(ctx) }()

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(certPEM)
	cli := &http.Client{
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "cell.local"},
		},
	}

	req, _ := http.NewRequest(http.MethodGet, "https://"+addr.String()+"/v1/items", nil)
	req.Header.Set("X-Alcatraz-Token", "top-secret-inbound-token")
	resp, err := cli.Do(req)
	if err != nil {
		t.Fatalf("https request failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	if resp.StatusCode != http.StatusOK || string(body) != "auth=top-secret-upstream-key" {
		t.Fatalf("unexpected response: status=%d body=%q", resp.StatusCode, string(body))
	}

	auditOut := auditBuf.String()
	if strings.Contains(auditOut, "top-secret-inbound-token") ||
		strings.Contains(auditOut, "top-secret-upstream-key") {
		t.Fatalf("audit log leaked secrets: %s", auditOut)
	}
	if !strings.Contains(auditOut, `"identity":"token:ci-runner"`) {
		t.Fatalf("audit log missing identity: %s", auditOut)
	}
}

func TestTLSPassthroughRoute_SNIValidation(t *testing.T) {
	certPEM, keyPEM := generateSelfSignedCert(t, "vault.partner.example")
	pair, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}

	upRawLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	upLn := tls.NewListener(upRawLn, &tls.Config{Certificates: []tls.Certificate{pair}})
	defer upLn.Close()

	go func() {
		for {
			c, err := upLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = conn.Write([]byte("vault-ok"))
			}(c)
		}
	}()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	route := v1alpha1.RouteSpec{
		Name: "vault",
		Listen: v1alpha1.RouteListenSpec{
			Port:     0,
			Protocol: v1alpha1.ProtocolTLSPassthrough,
			SNI:      []string{"vault.partner.example"},
		},
		Upstream: v1alpha1.UpstreamSpec{Host: "100.64.0.20", Port: 8200},
		Auth: v1alpha1.RouteAuthSpec{
			Inbound: v1alpha1.InboundAuthSpec{Mode: v1alpha1.InboundAuthNone},
		},
	}
	drv := &localForwardDriver{targetAddr: upRawLn.Addr().String()}
	sniRoute := proxy.NewTLSPassthroughRoute(
		"test-cell",
		route,
		"127.0.0.1",
		&v1alpha1.SourcePolicy{CIDRs: []string{"127.0.0.1/32"}},
		driver.NewDialer(drv),
		nil,
		nil,
		nil,
		nil,
	)
	addr, err := sniRoute.Listen(ctx)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = sniRoute.Serve(ctx) }()

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(certPEM)

	// Allowed SNI succeeds end-to-end without termination.
	c, err := tls.Dial(
		"tcp",
		addr.String(),
		&tls.Config{RootCAs: pool, ServerName: "vault.partner.example"},
	)
	if err != nil {
		t.Fatalf("allowed SNI dial failed: %v", err)
	}
	got, _ := io.ReadAll(c)
	_ = c.Close()
	if string(got) != "vault-ok" {
		t.Fatalf("got %q, want vault-ok", string(got))
	}

	// Unlisted SNI is rejected.
	if bad, err := tls.Dial(
		"tcp",
		addr.String(),
		&tls.Config{InsecureSkipVerify: true, ServerName: "evil.example"},
	); err == nil {
		_ = bad.Close()
		t.Fatal("expected unlisted SNI to be rejected")
	}
}

func TestL7Route_HTTP3QUIC(t *testing.T) {
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upLn.Close()
	upSrv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_, _ = w.Write([]byte("h3-ok"))
		}),
	}
	go func() { _ = upSrv.Serve(upLn) }()
	defer upSrv.Close()

	secDir := t.TempDir()
	certPEM, keyPEM := generateSelfSignedCert(t, "h3.local")
	_ = os.WriteFile(filepath.Join(secDir, "h3.crt"), certPEM, 0o600)
	_ = os.WriteFile(filepath.Join(secDir, "h3.key"), keyPEM, 0o600)

	route := v1alpha1.RouteSpec{
		Name: "h3-api",
		Listen: v1alpha1.RouteListenSpec{
			Port:     0,
			Protocol: v1alpha1.ProtocolHTTPS,
			HTTP3:    true,
			TLS: &v1alpha1.ListenerTLSConfig{
				CertRef: v1alpha1.SecretRef{Name: "h3.crt"},
				KeyRef:  v1alpha1.SecretRef{Name: "h3.key"},
			},
		},
		Upstream: v1alpha1.UpstreamSpec{Host: "100.64.0.20", Port: 80},
		Auth: v1alpha1.RouteAuthSpec{
			Inbound: v1alpha1.InboundAuthSpec{Mode: v1alpha1.InboundAuthNone},
		},
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	drv := &localForwardDriver{targetAddr: upLn.Addr().String()}
	l7, err := proxy.NewL7Route(
		"h3-cell",
		route,
		"127.0.0.1",
		"",
		&v1alpha1.SourcePolicy{CIDRs: []string{"127.0.0.1/32"}},
		driver.NewDialer(drv),
		secrets.NewFileResolver(secDir),
		nil,
		nil,
		nil,
		nil,
	)
	if err != nil {
		t.Fatal(err)
	}
	addr, err := l7.Listen(ctx)
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = l7.Serve(ctx) }()

	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(certPEM)
	h3Tr := &http3.Transport{
		TLSClientConfig: &tls.Config{RootCAs: pool, ServerName: "h3.local"},
	}
	defer h3Tr.Close()

	cli := &http.Client{Transport: h3Tr, Timeout: 5 * time.Second}
	resp, err := cli.Get("https://" + addr.String() + "/ping")
	if err != nil {
		t.Fatalf("HTTP/3 request failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()

	if resp.ProtoMajor != 3 || string(body) != "h3-ok" {
		t.Fatalf("unexpected HTTP/3 response: proto=%s body=%q", resp.Proto, string(body))
	}
}
