package auth

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/kclejeune/alcatraz/api/v1alpha1"
	"github.com/kclejeune/alcatraz/internal/secrets"
)

func TestBasicAuth_UsersGroupsAndRealm(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "alice-pwd"), []byte("s3cr3t-alice"), 0o600)

	inAuth, err := NewInbound(v1alpha1.InboundAuthSpec{
		Mode: v1alpha1.InboundAuthBasic,
		Basic: &v1alpha1.BasicAuthConfig{
			Realm: `Private "Admin"`,
			Users: []v1alpha1.BasicAuthUser{
				{
					Username:    "alice",
					PasswordRef: v1alpha1.SecretRef{Name: "alice-pwd"},
					Groups:      []string{"ops", "devs"},
				},
			},
		},
	}, secrets.NewFileResolver(dir))
	if err != nil {
		t.Fatalf("NewInbound basic: %v", err)
	}

	br, ok := inAuth.(BasicRealmProvider)
	if !ok || br.BasicRealm() != "Private Admin" {
		t.Fatalf("unexpected basic realm: %v", br)
	}

	reqBad := httptest.NewRequest(http.MethodGet, "/", nil)
	reqBad.SetBasicAuth("alice", "wrong")
	if _, _, err := inAuth.Authenticate(reqBad); err == nil {
		t.Fatal("expected wrong password to fail")
	}

	reqGood := httptest.NewRequest(http.MethodGet, "/", nil)
	reqGood.SetBasicAuth("alice", "s3cr3t-alice")
	pa := inAuth.(PrincipalAuthenticator)
	p, strip, err := pa.AuthenticatePrincipal(reqGood)
	if err != nil {
		t.Fatalf("expected valid basic auth to pass: %v", err)
	}
	if p.User != "alice" || len(p.Groups) != 2 || p.Groups[0] != "ops" {
		t.Fatalf("unexpected principal: %+v", p)
	}
	if len(strip) != 1 || strip[0] != "Authorization" {
		t.Fatalf("expected Authorization in strip headers, got %v", strip)
	}
}

func TestTrustedHeader_AllowedUsersAndGroups(t *testing.T) {
	inAuth, err := NewInbound(v1alpha1.InboundAuthSpec{
		Mode: v1alpha1.InboundAuthTrustedHeader,
		TrustedHeader: &v1alpha1.TrustedHeaderAuthConfig{
			UserHeader:    "X-Forwarded-User",
			GroupsHeader:  "X-Forwarded-Groups",
			From:          &v1alpha1.TrustedProxySpec{CIDRs: []string{"127.0.0.0/8"}},
			AllowedUsers:  []string{"admin@example.com"},
			AllowedGroups: []string{"sre"},
		},
	}, secrets.NewFileResolver(t.TempDir()))
	if err != nil {
		t.Fatalf("NewInbound trustedHeader: %v", err)
	}
	pa := inAuth.(PrincipalAuthenticator)

	// Denied user without allowed group.
	reqDeny := httptest.NewRequest(http.MethodGet, "/admin", nil)
	reqDeny.RemoteAddr = "127.0.0.1:12345"
	reqDeny.Header.Set("X-Forwarded-User", "bob@example.com")
	reqDeny.Header.Set("X-Forwarded-Groups", "devs,qa")
	if _, _, err := pa.AuthenticatePrincipal(reqDeny); err == nil {
		t.Fatal("expected user outside allowedUsers/allowedGroups to be rejected")
	}

	// Allowed via group.
	reqAllowGroup := httptest.NewRequest(http.MethodGet, "/admin", nil)
	reqAllowGroup.RemoteAddr = "127.0.0.1:12345"
	reqAllowGroup.Header.Set("X-Forwarded-User", "bob@example.com")
	reqAllowGroup.Header.Set("X-Forwarded-Groups", "devs,sre")
	p, _, err := pa.AuthenticatePrincipal(reqAllowGroup)
	if err != nil || p.User != "bob@example.com" {
		t.Fatalf("expected group-allowed user to pass, got p=%+v err=%v", p, err)
	}
}

func TestJWT_AllowedGroups(t *testing.T) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	jwksJSON, _ := json.Marshal(map[string]any{
		"keys": []map[string]any{
			{
				"kty": "EC",
				"crv": "P-256",
				"kid": "k1",
				"use": "sig",
				"alg": "ES256",
				"x":   base64.RawURLEncoding.EncodeToString(priv.X.FillBytes(make([]byte, 32))),
				"y":   base64.RawURLEncoding.EncodeToString(priv.Y.FillBytes(make([]byte, 32))),
			},
		},
	})
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "jwks"), jwksJSON, 0o600)

	inAuth, err := NewInbound(v1alpha1.InboundAuthSpec{
		Mode: v1alpha1.InboundAuthJWT,
		JWT: &v1alpha1.JWTAuthConfig{
			Issuer:        "https://idp.example.com",
			Audiences:     []string{"alcatraz"},
			JWKS:          v1alpha1.JWKSConfig{SecretRef: &v1alpha1.SecretRef{Name: "jwks"}},
			AllowedGroups: []string{"admins"},
		},
	}, secrets.NewFileResolver(dir))
	if err != nil {
		t.Fatalf("NewInbound jwt: %v", err)
	}
	pa := inAuth.(PrincipalAuthenticator)

	signToken := func(claims map[string]any) string {
		hdrB, _ := json.Marshal(map[string]string{"alg": "ES256", "kid": "k1"})
		clmB, _ := json.Marshal(claims)
		input := base64.RawURLEncoding.EncodeToString(
			hdrB,
		) + "." + base64.RawURLEncoding.EncodeToString(
			clmB,
		)
		sum := sha256.Sum256([]byte(input))
		r, s, err := ecdsa.Sign(rand.Reader, priv, sum[:])
		if err != nil {
			t.Fatalf("Sign: %v", err)
		}
		sig := append(r.FillBytes(make([]byte, 32)), s.FillBytes(make([]byte, 32))...)
		return input + "." + base64.RawURLEncoding.EncodeToString(sig)
	}

	exp := time.Now().Add(time.Hour).Unix()
	tokDeny := signToken(map[string]any{
		"iss": "https://idp.example.com", "aud": "alcatraz", "sub": "bob", "exp": exp,
		"groups": []string{"devs"},
	})
	reqDeny := httptest.NewRequest(http.MethodGet, "/", nil)
	reqDeny.Header.Set("Authorization", "Bearer "+tokDeny)
	if _, _, err := pa.AuthenticatePrincipal(reqDeny); err == nil {
		t.Fatal("expected JWT without allowed group to fail")
	}

	tokAllow := signToken(map[string]any{
		"iss": "https://idp.example.com", "aud": "alcatraz", "sub": "alice", "exp": exp,
		"groups": []string{"admins"},
	})
	reqAllow := httptest.NewRequest(http.MethodGet, "/", nil)
	reqAllow.Header.Set("Authorization", "Bearer "+tokAllow)
	p, _, err := pa.AuthenticatePrincipal(reqAllow)
	if err != nil || p.User != "alice" || len(p.Groups) != 1 || p.Groups[0] != "admins" {
		t.Fatalf("expected JWT with allowed group to pass, got p=%+v err=%v", p, err)
	}
}
