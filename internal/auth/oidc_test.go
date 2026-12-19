package auth

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
	"time"

	"github.com/kclejeune/alcatraz/api/v1alpha1"
	"github.com/kclejeune/alcatraz/internal/secrets"
)

func signTestJWT(t *testing.T, priv *rsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	hdrBytes, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": kid, "typ": "JWT"})
	payBytes, _ := json.Marshal(claims)
	signing := base64.RawURLEncoding.EncodeToString(
		hdrBytes,
	) + "." + base64.RawURLEncoding.EncodeToString(
		payBytes,
	)
	h := sha256.Sum256([]byte(signing))
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, h[:])
	if err != nil {
		t.Fatalf("sign jwt: %v", err)
	}
	return signing + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestOIDCAuthenticator_EndToEnd(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("gen rsa: %v", err)
	}

	var lastNonce string
	var idp *httptest.Server
	idp = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                 idp.URL,
				"authorization_endpoint": idp.URL + "/authorize",
				"token_endpoint":         idp.URL + "/token",
				"jwks_uri":               idp.URL + "/jwks",
			})
		case "/jwks":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]string{{
					"kty": "RSA",
					"alg": "RS256",
					"use": "sig",
					"kid": "k1",
					"n":   base64.RawURLEncoding.EncodeToString(priv.N.Bytes()),
					"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(priv.E)).Bytes()),
				}},
			})
		case "/token":
			tok := signTestJWT(t, priv, "k1", map[string]any{
				"iss":            idp.URL,
				"sub":            "user-123",
				"aud":            "alcatraz-client",
				"email":          "alice@example.com",
				"email_verified": true,
				"nonce":          lastNonce,
				"exp":            time.Now().Add(time.Hour).Unix(),
			})
			_ = json.NewEncoder(w).Encode(map[string]string{
				"access_token": "test-access-token",
				"token_type":   "Bearer",
				"id_token":     tok,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer idp.Close()

	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "oidc-client"), []byte("super-secret"), 0o600)
	_ = os.WriteFile(
		filepath.Join(dir, "oidc-cookie"),
		[]byte("cookie-encryption-secret-material"),
		0o600,
	)
	resolver := secrets.NewFileResolver(dir)

	oidcAuth, err := NewOIDCAuthenticator(&v1alpha1.OIDCAuthConfig{
		Issuer:          idp.URL,
		ClientID:        "alcatraz-client",
		ClientSecretRef: v1alpha1.SecretRef{Name: "oidc-client"},
		CookieSecretRef: v1alpha1.SecretRef{Name: "oidc-cookie"},
		RedirectURL:     "https://app.example.com/_alcatraz/oidc/callback",
		AllowedDomains:  []string{"example.com"},
	}, resolver, idp.Client())
	if err != nil {
		t.Fatalf("NewOIDCAuthenticator: %v", err)
	}

	var sawCookie, sawIdentity string
	handler := oidcAuth.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawCookie = r.Header.Get("Cookie")
		sawIdentity = OIDCIdentityFromContext(r.Context())
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("protected-ok"))
	}))

	// 1. Unauthenticated request redirects to IdP with PKCE challenge, nonce, and state cookie.
	rec1 := httptest.NewRecorder()
	handler.ServeHTTP(rec1, httptest.NewRequest(http.MethodGet, "/dashboard", nil))
	if rec1.Code != http.StatusFound {
		t.Fatalf("expected 302 redirect, got %d", rec1.Code)
	}
	loc, err := url.Parse(rec1.Header().Get("Location"))
	if err != nil {
		t.Fatalf("parse redirect: %v", err)
	}
	state := loc.Query().Get("state")
	lastNonce = loc.Query().Get("nonce")
	if state == "" || lastNonce == "" || loc.Query().Get("code_challenge") == "" {
		t.Fatalf("missing state, nonce, or PKCE challenge in redirect: %s", loc)
	}

	// Verify state cookie cannot be substituted for a session cookie (AAD domain separation).
	subReq := httptest.NewRequest(http.MethodGet, "/dashboard", nil)
	for _, c := range rec1.Result().Cookies() {
		if c.Name == scopedCookie(oidcStateCookie, state) {
			subReq.AddCookie(&http.Cookie{Name: oidcAuth.sessionCookie, Value: c.Value})
		}
	}
	subRec := httptest.NewRecorder()
	handler.ServeHTTP(subRec, subReq)
	if subRec.Code != http.StatusFound {
		t.Fatalf("expected state-as-session cookie substitution to fail (302), got %d", subRec.Code)
	}

	// 2. Callback exchanges code, verifies ID token & nonce, and issues encrypted session cookie.
	cbReq := httptest.NewRequest(
		http.MethodGet,
		"/_alcatraz/oidc/callback?code=abc&state="+url.QueryEscape(state),
		nil,
	)
	for _, c := range rec1.Result().Cookies() {
		cbReq.AddCookie(c)
	}
	rec2 := httptest.NewRecorder()
	handler.ServeHTTP(rec2, cbReq)
	if rec2.Code != http.StatusFound || rec2.Header().Get("Location") != "/dashboard" {
		t.Fatalf(
			"expected 302 to /dashboard, got %d loc=%q body=%q",
			rec2.Code,
			rec2.Header().Get("Location"),
			rec2.Body.String(),
		)
	}

	// 3. Subsequent request with session cookie succeeds and strips Alcatraz's OIDC cookie.
	req3 := httptest.NewRequest(http.MethodGet, "/dashboard", nil)
	for _, c := range rec2.Result().Cookies() {
		if c.Name == oidcAuth.sessionCookie {
			if !c.Secure {
				t.Fatalf("expected Secure flag on session cookie for https redirectURL")
			}
			req3.AddCookie(c)
		}
	}
	req3.AddCookie(&http.Cookie{Name: "app_pref", Value: "dark"})
	rec3 := httptest.NewRecorder()
	handler.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusOK || rec3.Body.String() != "protected-ok" {
		t.Fatalf("expected 200 protected-ok, got %d %q", rec3.Code, rec3.Body.String())
	}
	if sawCookie != "app_pref=dark" {
		t.Fatalf("expected OIDC cookie stripped, upstream saw %q", sawCookie)
	}
	if sawIdentity != "alice@example.com" {
		t.Fatalf("expected OIDC identity alice@example.com in context, got %q", sawIdentity)
	}

	// 4. Logout revokes the session server-side, so replaying the cookie restarts login.
	logoutReq := httptest.NewRequest(http.MethodPost, defaultLogoutPath, nil)
	replayReq := httptest.NewRequest(http.MethodGet, "/dashboard", nil)
	for _, c := range rec2.Result().Cookies() {
		if c.Name == oidcAuth.sessionCookie {
			logoutReq.AddCookie(c)
			replayReq.AddCookie(c)
		}
	}
	crossSite := logoutReq.Clone(logoutReq.Context())
	crossSite.Header.Set("Sec-Fetch-Site", "cross-site")
	crossSiteRec := httptest.NewRecorder()
	handler.ServeHTTP(crossSiteRec, crossSite)
	if crossSiteRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-site logout, got %d", crossSiteRec.Code)
	}
	logoutRec := httptest.NewRecorder()
	handler.ServeHTTP(logoutRec, logoutReq)
	if logoutRec.Code != http.StatusNoContent {
		t.Fatalf("expected 204 on logout, got %d", logoutRec.Code)
	}
	if cleared := logoutRec.Result().Cookies(); len(cleared) != 1 || cleared[0].MaxAge >= 0 ||
		!cleared[0].Secure {
		t.Fatalf("expected logout to clear the Secure session cookie, got %+v", cleared)
	}
	replayRec := httptest.NewRecorder()
	handler.ServeHTTP(replayRec, replayReq)
	if replayRec.Code != http.StatusFound || replayRec.Body.String() == "protected-ok" {
		t.Fatalf("expected revoked session to restart login (302), got %d", replayRec.Code)
	}
}

func TestOIDCClient_ReuseAcrossRoutes(t *testing.T) {
	priv, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("gen rsa: %v", err)
	}

	var discoveryCalls int
	var lastNonce string
	var idp *httptest.Server
	idp = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			discoveryCalls++
			_ = json.NewEncoder(w).Encode(map[string]any{
				"issuer":                 idp.URL,
				"authorization_endpoint": idp.URL + "/authorize",
				"token_endpoint":         idp.URL + "/token",
				"jwks_uri":               idp.URL + "/jwks",
			})
		case "/jwks":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"keys": []map[string]string{{
					"kty": "RSA",
					"alg": "RS256",
					"use": "sig",
					"kid": "k1",
					"n":   base64.RawURLEncoding.EncodeToString(priv.N.Bytes()),
					"e":   base64.RawURLEncoding.EncodeToString(big.NewInt(int64(priv.E)).Bytes()),
				}},
			})
		case "/token":
			tok := signTestJWT(t, priv, "k1", map[string]any{
				"iss":            idp.URL,
				"sub":            "user-456",
				"aud":            "shared-client",
				"email":          "bob@example.com",
				"email_verified": true,
				"groups":         []string{"viewers"},
				"nonce":          lastNonce,
				"exp":            time.Now().Add(time.Hour).Unix(),
			})
			_ = json.NewEncoder(w).Encode(map[string]string{
				"access_token": "tok",
				"token_type":   "Bearer",
				"id_token":     tok,
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer idp.Close()

	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "oidc-client"), []byte("shared-secret"), 0o600)
	_ = os.WriteFile(
		filepath.Join(dir, "oidc-cookie"),
		[]byte("shared-cookie-key-material-1234"),
		0o600,
	)
	resolver := secrets.NewFileResolver(dir)

	clients, err := BuildOIDCClients(map[string]v1alpha1.OIDCClientConfig{
		"corp": {
			Issuer:          idp.URL,
			ClientID:        "shared-client",
			ClientSecretRef: v1alpha1.SecretRef{Name: "oidc-client"},
			CookieSecretRef: v1alpha1.SecretRef{Name: "oidc-cookie"},
			RedirectURL:     "https://apps.example.com/_alcatraz/callback",
			AllowedDomains:  []string{"example.com"},
		},
	}, resolver, idp.Client())
	if err != nil {
		t.Fatalf("BuildOIDCClients: %v", err)
	}

	// Route A inherits client default allowlist (example.com) and redirectURL.
	routeA, err := NewOIDCAuthenticatorWithClients(&v1alpha1.OIDCAuthConfig{
		ClientRef: "corp",
	}, clients, resolver, idp.Client())
	if err != nil {
		t.Fatalf("routeA: %v", err)
	}
	// Route B shares the same origin/redirectURL but restricts access to ops group only.
	routeB, err := NewOIDCAuthenticatorWithClients(&v1alpha1.OIDCAuthConfig{
		ClientRef:     "corp",
		AllowedGroups: []string{"ops"},
	}, clients, resolver, idp.Client())
	if err != nil {
		t.Fatalf("routeB: %v", err)
	}
	// Route C uses a different host/redirectURL so cookies from Route A cannot replay on Route C.
	routeC, err := NewOIDCAuthenticatorWithClients(&v1alpha1.OIDCAuthConfig{
		ClientRef:   "corp",
		RedirectURL: "https://other.example.com/_alcatraz/callback",
	}, clients, resolver, idp.Client())
	if err != nil {
		t.Fatalf("routeC: %v", err)
	}

	okHandler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	hA := routeA.Middleware(okHandler)
	hB := routeB.Middleware(okHandler)
	hC := routeC.Middleware(okHandler)

	// Start login on Route A and Route C — discovery should only hit the IdP once!
	recA1 := httptest.NewRecorder()
	hA.ServeHTTP(recA1, httptest.NewRequest(http.MethodGet, "/a", nil))
	if recA1.Code != http.StatusFound {
		t.Fatalf("routeA login expected 302, got %d", recA1.Code)
	}
	recC1 := httptest.NewRecorder()
	hC.ServeHTTP(recC1, httptest.NewRequest(http.MethodGet, "/c", nil))
	if recC1.Code != http.StatusFound {
		t.Fatalf("routeC login expected 302, got %d", recC1.Code)
	}
	if discoveryCalls != 1 {
		t.Fatalf("expected shared OIDCClient to perform discovery once, got %d", discoveryCalls)
	}

	loc, _ := url.Parse(recA1.Header().Get("Location"))
	state := loc.Query().Get("state")
	lastNonce = loc.Query().Get("nonce")

	cbReq := httptest.NewRequest(
		http.MethodGet,
		"/_alcatraz/callback?code=xyz&state="+url.QueryEscape(state),
		nil,
	)
	for _, c := range recA1.Result().Cookies() {
		cbReq.AddCookie(c)
	}
	cbRec := httptest.NewRecorder()
	hA.ServeHTTP(cbRec, cbReq)
	if cbRec.Code != http.StatusFound {
		t.Fatalf("callback expected 302, got %d body=%q", cbRec.Code, cbRec.Body.String())
	}

	var sessionCookie *http.Cookie
	for _, c := range cbRec.Result().Cookies() {
		if c.Name == routeA.sessionCookie {
			sessionCookie = c
		}
	}
	if sessionCookie == nil {
		t.Fatal("missing session cookie after callback")
	}

	// Route A allows bob@example.com.
	reqA := httptest.NewRequest(http.MethodGet, "/a", nil)
	reqA.AddCookie(sessionCookie)
	recA2 := httptest.NewRecorder()
	hA.ServeHTTP(recA2, reqA)
	if recA2.Code != http.StatusOK {
		t.Fatalf("routeA expected 200, got %d", recA2.Code)
	}

	// Route B accepts the shared session cookie (same client + redirectURL) and enforces its own
	// ops-only group allowlist -> 403 Forbidden (not 302 redirect!).
	reqB := httptest.NewRequest(http.MethodGet, "/b", nil)
	reqB.AddCookie(sessionCookie)
	recB := httptest.NewRecorder()
	hB.ServeHTTP(recB, reqB)
	if recB.Code != http.StatusForbidden {
		t.Fatalf("routeB expected 403 for non-ops user on shared session, got %d", recB.Code)
	}

	// Route C has a different redirectURL scope -> session cookie is rejected -> 302 redirect.
	reqC := httptest.NewRequest(http.MethodGet, "/c", nil)
	reqC.AddCookie(sessionCookie)
	recC := httptest.NewRecorder()
	hC.ServeHTTP(recC, reqC)
	if recC.Code != http.StatusFound {
		t.Fatalf("routeC expected 302 for cookie from different redirectURL, got %d", recC.Code)
	}

	// A reloaded route must enforce its own TTL against the original issue time.
	short, err := clients["corp"].NewAuthenticator(
		&v1alpha1.OIDCAuthConfig{
			ClientRef:  "corp",
			SessionTTL: v1alpha1.Duration{Duration: time.Nanosecond},
		},
	)
	if err != nil {
		t.Fatal(err)
	}
	shortReq := httptest.NewRequest(http.MethodGet, "/", nil)
	shortReq.AddCookie(sessionCookie)
	if _, ok := routeA.readSession(shortReq); !ok {
		t.Fatal("session should be active")
	}
	if _, ok := short.readSession(shortReq); ok {
		t.Fatal("shortened TTL accepted an older session")
	}
	admin, err := clients["corp"].NewAuthenticator(&v1alpha1.OIDCAuthConfig{ClientRef: "corp"})
	if err != nil {
		t.Fatal(err)
	}
	admin.IsolateAdmin()
	if admin.sessionCookie == routeA.sessionCookie {
		t.Fatal("admin cookie collision")
	}
	adminReq := httptest.NewRequest(http.MethodGet, "/", nil)
	adminReq.AddCookie(&http.Cookie{Name: admin.sessionCookie, Value: sessionCookie.Value})
	if _, ok := admin.readSession(adminReq); ok {
		t.Fatal("route cookie accepted by admin")
	}
	// Two simultaneous tabs on one host must use independent state cookies.
	tab := httptest.NewRecorder()
	hA.ServeHTTP(tab, httptest.NewRequest(http.MethodGet, "/tab", nil))
	if tab.Result().Cookies()[0].Name == recA1.Result().Cookies()[0].Name {
		t.Fatal("login state cookie reused")
	}
	logout := httptest.NewRequest(http.MethodPost, defaultLogoutPath, nil)
	logout.AddCookie(sessionCookie)
	if _, ok := routeB.readSession(logout); !ok {
		t.Fatal("session lost before logout")
	}
	hB.ServeHTTP(httptest.NewRecorder(), logout)
	if _, ok := routeA.readSession(logout); ok {
		t.Fatal("shared session survived logout")
	}

	// Unknown clientRef returns an error.
	if _, err := NewOIDCAuthenticatorWithClients(&v1alpha1.OIDCAuthConfig{
		ClientRef: "does-not-exist",
	}, clients, resolver, idp.Client()); err == nil {
		t.Fatal("expected error for unknown clientRef")
	}
}

func TestDiscoveryCancellationAndBackoff(t *testing.T) {
	var hits atomic.Int32
	started, release := make(chan struct{}), make(chan struct{})
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if hits.Add(1) == 1 {
			close(started)
		}
		<-release
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer srv.Close()
	c := &OIDCClient{cfg: v1alpha1.OIDCClientConfig{Issuer: srv.URL}, httpClient: srv.Client()}
	done := make(chan error, 1)
	go func() { _, _, err := c.discover(t.Context()); done <- err }()
	<-started
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	_, _, err := c.discover(ctx)
	close(release)
	if err != context.Canceled {
		t.Fatalf("waiter: %v", err)
	}
	if <-done == nil {
		t.Fatal("expected discovery error")
	}
	if _, _, err := c.discover(t.Context()); err == nil || hits.Load() != 1 {
		t.Fatal("failed discovery retried without backoff")
	}
}

func TestBrowserMutationOrigins(t *testing.T) {
	for _, tc := range []struct {
		site, origin, public string
		ok                   bool
	}{
		{"same-site", "https://sibling.example", "", false},
		{"", "https://app.example", "", false},
		{"same-origin", "https://app.example", "https://app.example/callback", true},
		{"", "http://app.example", "", true},
		{"", "null", "", false},
	} {
		r := httptest.NewRequest(http.MethodPost, "http://app.example/", nil)
		r.Header.Set("Origin", tc.origin)
		r.Header.Set("Sec-Fetch-Site", tc.site)
		if SameOrigin(r, tc.public) != tc.ok {
			t.Errorf("origin case %+v", tc)
		}
	}
}
