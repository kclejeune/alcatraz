package auth

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/kclejeune/alcatraz/api/v1alpha1"
	"github.com/kclejeune/alcatraz/internal/secrets"
	"github.com/kclejeune/alcatraz/internal/source"
)

func TestSessionRevokerCapacityInvalidatesOldSessions(t *testing.T) {
	var r sessionRevoker
	expires := time.Now().Add(time.Hour)
	session := func(id string, epoch uint64) sessionMeta {
		return sessionMeta{SessionID: id, Epoch: epoch, ExpiresAt: expires}
	}
	for i := range maxRevokedSessions {
		r.Revoke(session(fmt.Sprintf("session-%d", i), 0))
	}
	if r.Active(session("session-0", 0)) {
		t.Fatal("first logged out session must be revoked")
	}
	if !r.Active(session("untouched", 0)) {
		t.Fatal("sessions that were not logged out must stay active below capacity")
	}
	r.Revoke(session("overflow", 0))
	if r.epoch != 1 || r.Active(session("session-0", 0)) || r.Active(session("overflow", 0)) ||
		r.Active(session("untouched", 0)) {
		t.Fatal("capacity must invalidate all sessions from the old epoch")
	}
	issued, err := r.Issue(time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if !r.Active(issued) {
		t.Fatal("new epoch should accept newly issued sessions")
	}
	if r.Active(sessionMeta{Epoch: 1, ExpiresAt: expires}) {
		t.Fatal("sessions without an ID cannot be revoked and must be rejected")
	}
	if r.Active(sessionMeta{SessionID: "old", Epoch: 1, ExpiresAt: time.Now()}) {
		t.Fatal("expired sessions must be rejected")
	}
}

func TestUpstreamPolicy_StripsClientIdentityAndForwardingHeaders(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "up-tok"), []byte("secret-val"), 0o600)

	pol, err := NewUpstreamPolicy(&v1alpha1.UpstreamAuthSpec{
		Mode:            v1alpha1.UpstreamAuthInjectHeader,
		ForwardIdentity: true,
		InjectHeader: &v1alpha1.InjectHeaderConfig{
			Header:    "Remote-User",
			SecretRef: v1alpha1.SecretRef{Name: "up-tok"},
		},
	}, secrets.NewFileResolver(dir), nil)
	if err != nil {
		t.Fatalf("NewUpstreamPolicy: %v", err)
	}

	req := httptest.NewRequest(http.MethodPost, "/", nil)
	forged := []string{
		"X-Alcatraz-User",
		"X-Alcatraz-Groups",
		"Remote-Groups",
		"Remote-Email",
		"X-Forwarded-User",
		"X-Forwarded-Groups",
		"X-Forwarded-For",
		"X-Forwarded-Proto",
		"X-Forwarded-Host",
		"X-Real-IP",
		"Forwarded",
		"Cf-Access-Authenticated-User-Email",
		"Cf-Access-Jwt-Assertion",
		"Tailscale-User-Login",
		"True-Client-IP",
	}
	req.Trailer = http.Header{}
	for _, h := range forged {
		req.Header.Set(h, "attacker-forged")
		req.Trailer.Set(h, "attacker-trailer")
	}
	req.Header.Set("Remote-User", "attacker")
	req.Header.Set("Accept", "application/json")

	pol.ApplyWithIdentity(req, nil, &Principal{User: "alice@example.com", Groups: []string{"ops"}})

	for _, h := range forged {
		if h == "X-Alcatraz-User" || h == "X-Alcatraz-Groups" {
			continue
		}
		if got := req.Header.Get(h); got != "" {
			t.Errorf("expected forged header %q to be stripped, got %q", h, got)
		}
		if got := req.Trailer.Get(h); got != "" {
			t.Errorf("expected forged trailer %q to be stripped, got %q", h, got)
		}
	}
	// Explicitly injected header and verified X-Alcatraz-* identity are synthesized AFTER
	// stripping.
	if got := req.Header.Get("Remote-User"); got != "secret-val" {
		t.Errorf("expected explicit injectHeader Remote-User=secret-val, got %q", got)
	}
	if got := req.Header.Get("X-Alcatraz-User"); got != "alice@example.com" {
		t.Errorf("expected verified X-Alcatraz-User, got %q", got)
	}
	if got := req.Header.Get("X-Alcatraz-Groups"); got != "ops" {
		t.Errorf("expected verified X-Alcatraz-Groups, got %q", got)
	}
	if got := req.Header.Get("Accept"); got != "application/json" {
		t.Errorf("expected ordinary header Accept preserved, got %q", got)
	}
}

func TestTrustedHeader_ChecksProxyPeerUnderProxyV2(t *testing.T) {
	in, err := NewInbound(v1alpha1.InboundAuthSpec{
		Mode: v1alpha1.InboundAuthTrustedHeader,
		TrustedHeader: &v1alpha1.TrustedHeaderAuthConfig{
			UserHeader: "Remote-User",
			From: &v1alpha1.TrustedProxySpec{
				CIDRs: []string{"10.0.0.2/32"},
			},
		},
	}, nil)
	if err != nil {
		t.Fatalf("NewInbound: %v", err)
	}

	// Case 1: Untrusted transport proxy 198.51.100.10 asserts client IP 10.0.0.2 via PROXY v2.
	// Must be REJECTED because the transport peer is not in trustedHeader.from.cidrs.
	reqSpoof := httptest.NewRequest(http.MethodGet, "/", nil)
	reqSpoof.RemoteAddr = "10.0.0.2:45000"
	reqSpoof.Header.Set("Remote-User", "admin")
	reqSpoof = reqSpoof.WithContext(
		source.WithProxyIP(reqSpoof.Context(), netip.MustParseAddr("198.51.100.10")),
	)
	if _, _, err := in.Authenticate(reqSpoof); err == nil {
		t.Fatal(
			"expected untrusted transport proxy to be rejected even when PROXY v2 asserts trusted IP",
		)
	}

	// Case 2: Trusted transport proxy 10.0.0.2 asserts public client IP 203.0.113.50 via PROXY v2.
	// Must be ACCEPTED because the transport proxy IS in trustedHeader.from.cidrs.
	reqValid := httptest.NewRequest(http.MethodGet, "/", nil)
	reqValid.RemoteAddr = "203.0.113.50:55000"
	reqValid.Header.Set("Remote-User", "alice")
	reqValid = reqValid.WithContext(
		source.WithProxyIP(reqValid.Context(), netip.MustParseAddr("10.0.0.2")),
	)
	id, _, err := in.Authenticate(reqValid)
	if err != nil || id != "user:alice" {
		t.Fatalf(
			"expected trusted transport proxy to authenticate alice, got id=%q err=%v",
			id,
			err,
		)
	}
}

func TestPasswordAuthenticator_PublicOriginSecureCookieAndRevocation(t *testing.T) {
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, "pin"), []byte("123456"), 0o600)
	_ = os.WriteFile(filepath.Join(dir, "ckey"), []byte("0123456789abcdef0123456789abcdef"), 0o600)

	pwdAuth, err := NewPasswordAuthenticator(&v1alpha1.PasswordAuthConfig{
		SecretRef:       v1alpha1.SecretRef{Name: "pin"},
		CookieSecretRef: v1alpha1.SecretRef{Name: "ckey"},
		PublicOrigin:    "https://admin.example.com",
	}, secrets.NewFileResolver(dir))
	if err != nil {
		t.Fatalf("NewPasswordAuthenticator: %v", err)
	}

	h := pwdAuth.Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	// Plain HTTP request (behind HTTPS edge) must still get Secure=true cookie and no-store.
	form := url.Values{"password": {"123456"}, "returnTo": {"/"}}
	loginReq := httptest.NewRequest(
		http.MethodPost,
		"/_alcatraz/login",
		strings.NewReader(form.Encode()),
	)
	loginReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	loginRec := httptest.NewRecorder()
	h.ServeHTTP(loginRec, loginReq)
	if loginRec.Code != http.StatusFound {
		t.Fatalf("expected 302 on login, got %d", loginRec.Code)
	}
	if loginRec.Header().Get("Cache-Control") != "no-store" {
		t.Fatalf(
			"expected Cache-Control: no-store on login response, got %q",
			loginRec.Header().Get("Cache-Control"),
		)
	}
	cookies := loginRec.Result().Cookies()
	if len(cookies) == 0 || !cookies[0].Secure {
		t.Fatalf("expected Secure cookie when publicOrigin is https://, got %+v", cookies)
	}

	// Cookie works before logout.
	okReq := httptest.NewRequest(http.MethodGet, "/panel", nil)
	okReq.AddCookie(cookies[0])
	okRec := httptest.NewRecorder()
	h.ServeHTTP(okRec, okReq)
	if okRec.Code != http.StatusOK {
		t.Fatalf("expected 200 before logout, got %d", okRec.Code)
	}

	// Cross-site logout is rejected.
	xsLogout := httptest.NewRequest(http.MethodPost, "/_alcatraz/logout", nil)
	xsLogout.Header.Set("Sec-Fetch-Site", "cross-site")
	xsLogout.AddCookie(cookies[0])
	xsRec := httptest.NewRecorder()
	h.ServeHTTP(xsRec, xsLogout)
	if xsRec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 on cross-site logout, got %d", xsRec.Code)
	}

	// Same-origin logout revokes the session server-side and clears the cookie.
	logoutReq := httptest.NewRequest(http.MethodPost, "/_alcatraz/logout", nil)
	logoutReq.Header.Set("Sec-Fetch-Site", "same-origin")
	logoutReq.AddCookie(cookies[0])
	logoutRec := httptest.NewRecorder()
	h.ServeHTTP(logoutRec, logoutReq)
	if logoutRec.Code != http.StatusFound {
		t.Fatalf("expected 302 on logout, got %d", logoutRec.Code)
	}

	// Replaying the old cookie after logout must be rejected (302 to login).
	replayReq := httptest.NewRequest(http.MethodGet, "/panel", nil)
	replayReq.AddCookie(cookies[0])
	replayRec := httptest.NewRecorder()
	h.ServeHTTP(replayRec, replayReq)
	if replayRec.Code != http.StatusFound {
		t.Fatalf("expected revoked cookie to redirect to login (302), got %d", replayRec.Code)
	}
}

func TestPasswordAuthenticator_LoginLimiterHardBound(t *testing.T) {
	p := &PasswordAuthenticator{}

	// 1. Global rate cap bounds total attempts across distinct source IPs.
	allowed := 0
	for i := range 150 {
		if p.allowLoginAttempt(fmt.Sprintf("198.51.100.%d:1234", i)) {
			allowed++
		}
	}
	if allowed != maxGlobalLoginAttempts {
		t.Fatalf("expected global cap of %d attempts, got %d", maxGlobalLoginAttempts, allowed)
	}

	// 2. Even if global bucket is reset repeatedly, attempts map never grows past hard cap.
	for i := range maxLoginAttemptEntries + 200 {
		p.attemptMu.Lock()
		p.globalBucket.count = 0
		p.attemptMu.Unlock()
		ok := p.allowLoginAttempt(fmt.Sprintf("203.0.%d.%d:443", i/256, i%256))
		if len(p.attempts) > maxLoginAttemptEntries {
			t.Fatalf(
				"attempts map exceeded hard bound %d: len=%d",
				maxLoginAttemptEntries,
				len(p.attempts),
			)
		}
		if i >= maxLoginAttemptEntries && ok {
			t.Fatalf("expected new IP %d to fail closed when attempts map is full", i)
		}
	}
}
