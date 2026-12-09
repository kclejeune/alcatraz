package auth_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/kclejeune/alcatraz/api/v1alpha1"
	"github.com/kclejeune/alcatraz/internal/auth"
	"github.com/kclejeune/alcatraz/internal/secrets"
)

func TestInboundTokenAndUpstreamPolicy(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "tok-a"), []byte("super-secret-token\n"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "up-key"), []byte("upstream-api-key"), 0o600)
	res := secrets.NewFileResolver(dir)

	in, err := auth.NewInbound(v1alpha1.InboundAuthSpec{
		Mode: v1alpha1.InboundAuthToken,
		Token: &v1alpha1.TokenAuthConfig{
			Header: "X-Alcatraz-Token",
			Tokens: []v1alpha1.NamedToken{
				{Name: "backup-job", SecretRef: v1alpha1.SecretRef{Name: "tok-a"}},
			},
		},
	}, res)
	if err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("X-Alcatraz-Token", "wrong")
	if _, _, err := in.Authenticate(req); err == nil {
		t.Fatal("expected wrong token to fail")
	}

	req.Header.Set("X-Alcatraz-Token", "super-secret-token")
	req.Header.Set("X-Alcatraz-Forged", "evil")
	req.Header.Set("Cookie", "session=dropme")

	id, strip, err := in.Authenticate(req)
	if err != nil {
		t.Fatalf("expected valid token, got: %v", err)
	}
	if id != "token:backup-job" {
		t.Fatalf("unexpected identity: %q", id)
	}

	up, err := auth.NewUpstreamPolicy(&v1alpha1.UpstreamAuthSpec{
		Mode:         v1alpha1.UpstreamAuthInjectHeader,
		StripHeaders: []string{"Cookie"},
		InjectHeader: &v1alpha1.InjectHeaderConfig{
			Header:    "Authorization",
			Prefix:    "Bearer ",
			SecretRef: v1alpha1.SecretRef{Name: "up-key"},
		},
	}, res, nil)
	if err != nil {
		t.Fatal(err)
	}
	up.Apply(req, strip)

	if req.Header.Get("X-Alcatraz-Token") != "" {
		t.Fatal("inbound token header was not stripped")
	}
	if req.Header.Get("X-Alcatraz-Forged") != "" {
		t.Fatal("X-Alcatraz-* header was not stripped")
	}
	if req.Header.Get("Cookie") != "" {
		t.Fatal("configured stripHeader Cookie was not stripped")
	}
	if got := req.Header.Get("Authorization"); got != "Bearer upstream-api-key" {
		t.Fatalf("unexpected injected Authorization header: %q", got)
	}
}

func TestInboundTrustedHeader_RejectsForgedPeer(t *testing.T) {
	in, err := auth.NewInbound(v1alpha1.InboundAuthSpec{
		Mode: v1alpha1.InboundAuthTrustedHeader,
		TrustedHeader: &v1alpha1.TrustedHeaderAuthConfig{
			UserHeader:   "Remote-User",
			GroupsHeader: "Remote-Groups",
			From:         &v1alpha1.TrustedProxySpec{CIDRs: []string{"192.168.10.5/32"}},
		},
	}, secrets.NewFileResolver(t.TempDir()))
	if err != nil {
		t.Fatal(err)
	}

	// Forged request from unlisted IP must fail.
	forged := httptest.NewRequest(http.MethodGet, "/", nil)
	forged.RemoteAddr = "192.168.10.99:50000"
	forged.Header.Set("Remote-User", "admin")
	if _, _, err := in.Authenticate(forged); err == nil {
		t.Fatal("expected forged trustedHeader from unlisted IP to be rejected")
	}

	// Legitimate request from listed proxy IP succeeds.
	okReq := httptest.NewRequest(http.MethodGet, "/", nil)
	okReq.RemoteAddr = "192.168.10.5:50000"
	okReq.Header.Set("Remote-User", "alice")
	id, strip, err := in.Authenticate(okReq)
	if err != nil {
		t.Fatalf("expected trusted proxy request to pass: %v", err)
	}
	if id != "user:alice" || len(strip) != 2 {
		t.Fatalf("unexpected id=%q strip=%v", id, strip)
	}
}

func TestInboundJWT_EdDSAStaticJWKS(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	jwksJSON, _ := json.Marshal(map[string]any{
		"keys": []map[string]string{
			{
				"kty": "OKP",
				"crv": "Ed25519",
				"kid": "k1",
				"x":   base64.RawURLEncoding.EncodeToString(pub),
			},
		},
	})
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "jwks"), jwksJSON, 0o600)

	in, err := auth.NewInbound(v1alpha1.InboundAuthSpec{
		Mode: v1alpha1.InboundAuthJWT,
		JWT: &v1alpha1.JWTAuthConfig{
			Header:    "Cf-Access-Jwt-Assertion",
			Issuer:    "https://team.cloudflareaccess.com",
			Audiences: []string{"app-aud-1"},
			JWKS:      v1alpha1.JWKSConfig{SecretRef: &v1alpha1.SecretRef{Name: "jwks"}},
		},
	}, secrets.NewFileResolver(dir))
	if err != nil {
		t.Fatal(err)
	}

	sign := func(claims map[string]any) string {
		hdr, _ := json.Marshal(map[string]string{"alg": "EdDSA", "kid": "k1"})
		pl, _ := json.Marshal(claims)
		input := base64.RawURLEncoding.EncodeToString(
			hdr,
		) + "." + base64.RawURLEncoding.EncodeToString(
			pl,
		)
		sig := ed25519.Sign(priv, []byte(input))
		return input + "." + base64.RawURLEncoding.EncodeToString(sig)
	}

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("Cf-Access-Jwt-Assertion", sign(map[string]any{
		"iss": "https://team.cloudflareaccess.com",
		"aud": []string{"app-aud-1"},
		"sub": "alice@example.com",
		"exp": time.Now().Add(time.Hour).Unix(),
	}))
	id, _, err := in.Authenticate(req)
	if err != nil {
		t.Fatalf("expected valid JWT, got: %v", err)
	}
	if id != "jwt:alice@example.com" {
		t.Fatalf("unexpected identity: %q", id)
	}

	// Wrong audience must fail.
	req.Header.Set("Cf-Access-Jwt-Assertion", sign(map[string]any{
		"iss": "https://team.cloudflareaccess.com",
		"aud": []string{"other-aud"},
		"sub": "alice@example.com",
		"exp": time.Now().Add(time.Hour).Unix(),
	}))
	if _, _, err := in.Authenticate(req); err == nil {
		t.Fatal("expected wrong audience JWT to be rejected")
	}
}
