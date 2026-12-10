package auth

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/kclejeune/alcatraz/api/v1alpha1"
	"github.com/kclejeune/alcatraz/internal/secrets"
)

func TestPasswordAuthenticator_EndToEnd(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "route-pin"), []byte("424242"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "cookie-key"), []byte("session-encryption-key"), 0o600)

	pwdAuth, err := NewPasswordAuthenticator(&v1alpha1.PasswordAuthConfig{
		SecretRef:       v1alpha1.SecretRef{Name: "route-pin"},
		CookieSecretRef: v1alpha1.SecretRef{Name: "cookie-key"},
		Title:           "Photos Share",
	}, secrets.NewFileResolver(dir))
	if err != nil {
		t.Fatalf("NewPasswordAuthenticator: %v", err)
	}

	var sawCookie, sawUser string
	h := pwdAuth.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawCookie = r.Header.Get("Cookie")
		if p, ok := PrincipalFromContext(r.Context()); ok {
			sawUser = p.User
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("album-ok"))
	}))

	// 1. Unauthenticated request redirects to login form.
	rec1 := httptest.NewRecorder()
	h.ServeHTTP(rec1, httptest.NewRequest(http.MethodGet, "/albums", nil))
	if rec1.Code != http.StatusFound ||
		rec1.Header().Get("Location") != "/_alcatraz/login?returnTo=%2Falbums" {
		t.Fatalf(
			"expected 302 to login, got %d loc=%q",
			rec1.Code,
			rec1.Header().Get("Location"),
		)
	}

	// 2. Wrong password returns 401 without setting cookie.
	badForm := url.Values{"password": {"000000"}, "returnTo": {"/albums"}}
	reqBad := httptest.NewRequest(
		http.MethodPost,
		"/_alcatraz/login",
		strings.NewReader(badForm.Encode()),
	)
	reqBad.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recBad := httptest.NewRecorder()
	h.ServeHTTP(recBad, reqBad)
	if recBad.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on wrong PIN, got %d", recBad.Code)
	}

	// 3. Correct PIN sets encrypted cookie and redirects to /albums.
	goodForm := url.Values{"password": {"424242"}, "returnTo": {"/albums"}}
	reqGood := httptest.NewRequest(
		http.MethodPost,
		"/_alcatraz/login",
		strings.NewReader(goodForm.Encode()),
	)
	reqGood.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	recGood := httptest.NewRecorder()
	h.ServeHTTP(recGood, reqGood)
	if recGood.Code != http.StatusFound || recGood.Header().Get("Location") != "/albums" {
		t.Fatalf(
			"expected 302 to /albums, got %d loc=%q",
			recGood.Code,
			recGood.Header().Get("Location"),
		)
	}

	// 4. Subsequent request passes, strips password cookie, and attaches Principal.
	req3 := httptest.NewRequest(http.MethodGet, "/albums", nil)
	for _, c := range recGood.Result().Cookies() {
		req3.AddCookie(c)
	}
	req3.AddCookie(&http.Cookie{Name: "app_session", Value: "keep"})
	rec3 := httptest.NewRecorder()
	h.ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusOK || rec3.Body.String() != "album-ok" {
		t.Fatalf("expected 200 album-ok, got %d %q", rec3.Code, rec3.Body.String())
	}
	if sawCookie != "app_session=keep" {
		t.Fatalf("expected password cookie stripped, got %q", sawCookie)
	}
	if sawUser != "password" {
		t.Fatalf("expected principal user 'password', got %q", sawUser)
	}
}

func TestUpstreamPolicy_ForwardIdentity(t *testing.T) {
	pol, err := NewUpstreamPolicy(&v1alpha1.UpstreamAuthSpec{
		Mode:            v1alpha1.UpstreamAuthPassthrough,
		ForwardIdentity: true,
	}, nil, nil)
	if err != nil {
		t.Fatalf("NewUpstreamPolicy: %v", err)
	}
	req := httptest.NewRequest(http.MethodGet, "/", nil)
	req.Header.Set("X-Alcatraz-User", "spoofed@evil.com")
	req.Header.Set("X-Alcatraz-Groups", "admin")

	pol.ApplyWithIdentity(req, nil, &Principal{
		User:   "alice@example.com",
		Groups: []string{"devs", "photos"},
	})
	if got := req.Header.Get("X-Alcatraz-User"); got != "alice@example.com" {
		t.Fatalf("expected X-Alcatraz-User alice@example.com, got %q", got)
	}
	if got := req.Header.Get("X-Alcatraz-Groups"); got != "devs,photos" {
		t.Fatalf("expected X-Alcatraz-Groups devs,photos, got %q", got)
	}
}
