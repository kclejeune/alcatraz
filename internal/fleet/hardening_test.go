package fleet

import (
	"context"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kclejeune/alcatraz/api/v1alpha1"
)

func TestValidateListenerSecurity(t *testing.T) {
	validSources := &v1alpha1.SourcePolicy{CIDRs: []string{"192.168.10.0/24"}}
	validAuth := &v1alpha1.InboundAuthSpec{
		Mode: v1alpha1.InboundAuthToken,
		Token: &v1alpha1.TokenAuthConfig{
			Tokens: []v1alpha1.NamedToken{
				{Name: "ops", SecretRef: v1alpha1.SecretRef{Name: "tok"}},
			},
		},
	}
	validTLS := &v1alpha1.ListenerTLSConfig{
		CertRef: v1alpha1.SecretRef{Name: "cert"},
		KeyRef:  v1alpha1.SecretRef{Name: "key"},
	}

	narrowEdge := &TrustedEdgeConfig{Enabled: true, CIDRs: []string{"10.0.0.5/32"}}
	passwordAuth := func(origin string) *v1alpha1.InboundAuthSpec {
		return &v1alpha1.InboundAuthSpec{
			Mode: v1alpha1.InboundAuthPassword,
			Password: &v1alpha1.PasswordAuthConfig{
				PublicOrigin:    origin,
				SecretRef:       v1alpha1.SecretRef{Name: "pw"},
				CookieSecretRef: v1alpha1.SecretRef{Name: "key"},
			},
		}
	}

	for _, tc := range []struct {
		name    string
		addr    string
		sec     ListenerSecurity
		wantErr string // empty means valid
	}{
		{name: "loopback allows local dev without auth or TLS", addr: "127.0.0.1:9090"},
		{
			name:    "non-loopback without sources",
			sec:     ListenerSecurity{Auth: validAuth, TLS: validTLS},
			wantErr: "requires sources.cidrs",
		},
		{
			name:    "non-loopback without auth",
			sec:     ListenerSecurity{Sources: validSources, TLS: validTLS},
			wantErr: "requires inbound authentication",
		},
		{
			name: "non-loopback with auth.mode none",
			sec: ListenerSecurity{
				Sources: validSources,
				Auth: &v1alpha1.InboundAuthSpec{
					Mode:                 v1alpha1.InboundAuthNone,
					AllowUnauthenticated: true,
				},
				TLS: validTLS,
			},
			wantErr: "requires inbound authentication",
		},
		{
			name:    "non-loopback without TLS or trustedEdge",
			sec:     ListenerSecurity{Sources: validSources, Auth: validAuth},
			wantErr: "requires tls or an explicit trustedEdge",
		},
		{
			name: "disabled trustedEdge does not replace TLS",
			sec: ListenerSecurity{
				Sources:     validSources,
				Auth:        validAuth,
				TrustedEdge: &TrustedEdgeConfig{CIDRs: narrowEdge.CIDRs},
			},
			wantErr: "requires tls or an explicit trustedEdge",
		},
		{
			name: "wildcard trustedEdge",
			sec: ListenerSecurity{
				Sources:     validSources,
				Auth:        validAuth,
				TrustedEdge: &TrustedEdgeConfig{Enabled: true, CIDRs: []string{"0.0.0.0/0"}},
			},
			wantErr: "wildcard prefix",
		},
		{
			name: "narrow trustedEdge",
			sec:  ListenerSecurity{Sources: validSources, Auth: validAuth, TrustedEdge: narrowEdge},
		},
		{
			name: "password behind trustedEdge without https origin",
			sec: ListenerSecurity{
				Sources: validSources, Auth: passwordAuth(""), TrustedEdge: narrowEdge,
			},
			wantErr: "requires password.publicOrigin",
		},
		{
			name: "password behind trustedEdge with https origin",
			sec: ListenerSecurity{
				Sources:     validSources,
				Auth:        passwordAuth("https://fleet.example.com"),
				TrustedEdge: narrowEdge,
			},
		},
		{
			name: "public OIDC without claim allowlists",
			sec: ListenerSecurity{
				Sources: &v1alpha1.SourcePolicy{CIDRs: []string{"0.0.0.0/0"}},
				Auth: &v1alpha1.InboundAuthSpec{
					Mode: v1alpha1.InboundAuthOIDC,
					OIDC: &v1alpha1.OIDCAuthConfig{
						Issuer:          "https://idp.example.com",
						ClientID:        "fleet",
						ClientSecretRef: v1alpha1.SecretRef{Name: "cs"},
						CookieSecretRef: v1alpha1.SecretRef{Name: "ck"},
						RedirectURL:     "https://fleet.example.com/cb",
					},
				},
				TLS: validTLS,
			},
			wantErr: "requires at least one of allowedEmails",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			addr := tc.addr
			if addr == "" {
				addr = "0.0.0.0:9090"
			}
			err := tc.sec.validate(addr)
			if tc.wantErr == "" && err != nil {
				t.Fatalf("expected valid listener, got %v", err)
			}
			if tc.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tc.wantErr)) {
				t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
			}
		})
	}
}

func TestLoadConfig_AppliesListenerSecurity(t *testing.T) {
	path := filepath.Join(t.TempDir(), "fleet.yaml")
	load := func(doc string) (*Config, error) {
		t.Helper()
		if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
			t.Fatal(err)
		}
		return LoadConfig(path)
	}
	const secured = `
listen: { address: 0.0.0.0, port: 9443 }
sources: { cidrs: [192.168.10.0/24] }
auth: { mode: token, token: { tokens: [{ name: ops, secretRef: { name: tok } }] } }
`
	if _, err := load(secured); err == nil {
		t.Fatal("expected non-loopback config without TLS or trustedEdge to fail")
	}
	cfg, err := load(secured + "trustedEdge: { enabled: true, cidrs: [10.0.0.5/32] }\n")
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if cfg.Sources == nil || cfg.Auth == nil || !cfg.TrustedEdge.active() {
		t.Fatalf("listener security fields were not decoded: %+v", cfg)
	}

	// A --fleet-listen override rebinds the same policy, so Start must re-validate it.
	local, err := load("listen: { address: 127.0.0.1 }\n")
	if err != nil {
		t.Fatalf("LoadConfig loopback: %v", err)
	}
	srv := NewServer(nil, local.ListenerSecurity, nil)
	if _, _, err := srv.Start(context.Background(), "0.0.0.0:0", nil); err == nil {
		t.Fatal("expected Start to reject rebinding a loopback-only policy")
	}
}

func TestStart_SourceWrapFailureReturnsError(t *testing.T) {
	srv := NewServer(nil, ListenerSecurity{Sources: &v1alpha1.SourcePolicy{
		CIDRs:         []string{"127.0.0.1/32"},
		ProxyProtocol: &v1alpha1.ProxyProtocolSpec{TrustedProxies: []string{"bad"}},
	}}, nil)
	if _, _, err := srv.Start(context.Background(), "127.0.0.1:0", nil); err == nil {
		t.Fatal("expected invalid trustedProxies to fail")
	}
}

func TestPollingSource_DisablesRedirectsAndValidatesURLs(t *testing.T) {
	var redirectTargetHit bool
	var leakedAuth string
	evil := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirectTargetHit = true
		leakedAuth = r.Header.Get("Authorization")
		w.WriteHeader(http.StatusOK)
	}))
	defer evil.Close()

	cell := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, evil.URL+r.URL.Path, http.StatusFound)
	}))
	defer cell.Close()

	src := NewPollingSource([]CellEndpoint{
		{
			Name:     "redirect-cell",
			APIURL:   cell.URL,
			TokenRef: &v1alpha1.SecretRef{Name: "tok"},
		},
		{
			Name:     "plaintext-offhost-token",
			APIURL:   "http://cell.internal:9090",
			TokenRef: &v1alpha1.SecretRef{Name: "tok"},
		},
		{
			Name:   "bad-scheme",
			APIURL: "file:///etc/passwd",
		},
	}, mapResolver{"tok": []byte("super-secret-token")}, cell.Client())

	snap, err := src.Snapshot(context.Background())
	if err != nil {
		t.Fatalf("Snapshot: %v", err)
	}
	if redirectTargetHit || leakedAuth != "" {
		t.Fatalf(
			"poller followed redirect or leaked token: hit=%v auth=%q",
			redirectTargetHit,
			leakedAuth,
		)
	}
	for _, c := range snap.Cells {
		if c.Error == "" {
			t.Errorf("expected error for cell %q, got none", c.Name)
		}
		if c.Name == "plaintext-offhost-token" && !strings.Contains(c.Error, "https://") {
			t.Errorf("expected https:// requirement error for %q, got %q", c.Name, c.Error)
		}
	}
}

func TestRejectInvalidListenerAuth(t *testing.T) {
	for _, in := range []v1alpha1.InboundAuthSpec{
		{Mode: v1alpha1.InboundAuthToken},
		{Mode: v1alpha1.InboundAuthJWT},
		{Mode: v1alpha1.InboundAuthTrustedHeader, TrustedHeader: &v1alpha1.TrustedHeaderAuthConfig{UserHeader: "Remote-User", From: &v1alpha1.TrustedProxySpec{}}},
		{Mode: v1alpha1.InboundAuthMTLS, MTLS: &v1alpha1.MTLSAuthConfig{CARef: v1alpha1.SecretRef{Name: "ca"}}},
		{Mode: v1alpha1.InboundAuthOIDC, OIDC: &v1alpha1.OIDCAuthConfig{Issuer: "http://idp.example", RedirectURL: "http://fleet.example/cb", ClientID: "app", ClientSecretRef: v1alpha1.SecretRef{Name: "cs"}, CookieSecretRef: v1alpha1.SecretRef{Name: "ck"}}},
	} {
		sec := ListenerSecurity{
			Sources:     &v1alpha1.SourcePolicy{CIDRs: []string{"10.1.2.3/32"}},
			TrustedEdge: &TrustedEdgeConfig{Enabled: true, CIDRs: []string{"10.1.2.3/32"}},
			Auth:        &in,
		}
		if err := sec.validate(":9090"); err == nil {
			t.Errorf("accepted invalid %s", in.Mode)
		}
	}
	for _, raw := range []string{"::ffff:0.0.0.0/96", "::/1", "10.0.0.0/8"} {
		sec := ListenerSecurity{
			TrustedEdge: &TrustedEdgeConfig{Enabled: true, CIDRs: []string{raw}},
		}
		if err := sec.validate("127.0.0.1:9090"); err == nil {
			t.Errorf("accepted %s", raw)
		}
	}
}
