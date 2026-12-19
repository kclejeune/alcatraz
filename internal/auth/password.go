package auth

import (
	"crypto/cipher"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"html"
	"maps"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/kclejeune/alcatraz/api/v1alpha1"
	"github.com/kclejeune/alcatraz/internal/secrets"
)

const (
	pwdSessionCookie       = "alcatraz_pwd_session"
	defaultPwdLoginPath    = "/_alcatraz/login"
	defaultLogoutPath      = "/_alcatraz/logout"
	defaultPwdTTL          = 8 * time.Hour
	maxLoginAttemptEntries = 1024
	maxLoginAttemptsPerIP  = 10
	maxGlobalLoginAttempts = 100
	loginAttemptWindow     = 10 * time.Second
)

// loginAttemptBucket counts login attempts within a fixed window.
type loginAttemptBucket struct {
	count int
	reset time.Time
}

// roll starts a fresh window once the previous one has elapsed.
func (b *loginAttemptBucket) roll(now time.Time) {
	if now.After(b.reset) {
		*b = loginAttemptBucket{reset: now.Add(loginAttemptWindow)}
	}
}

// PasswordAuthenticator guards an HTTP/HTTPS route with a lightweight PIN or password login form
// and an AES-256-GCM encrypted session cookie.
type PasswordAuthenticator struct {
	cookieName   string
	publicOrigin string
	passwordHash [32]byte
	aead         cipher.AEAD
	sessionAAD   []byte
	loginPath    string
	logoutPath   string
	secureCookie bool
	title        string
	sessionTTL   time.Duration
	revoker      sessionRevoker

	attemptMu    sync.Mutex
	attempts     map[string]*loginAttemptBucket
	globalBucket loginAttemptBucket
}

// NewPasswordAuthenticator constructs a PasswordAuthenticator from config and resolved secrets.
func NewPasswordAuthenticator(
	cfg *v1alpha1.PasswordAuthConfig,
	resolver secrets.Resolver,
) (*PasswordAuthenticator, error) {
	if cfg == nil {
		return nil, errors.New("password auth config is required")
	}
	secretBytes, err := resolver.Resolve(cfg.SecretRef)
	if err != nil {
		return nil, fmt.Errorf("resolve password secretRef: %w", err)
	}
	pwd := strings.TrimSpace(string(secretBytes))
	if pwd == "" {
		return nil, errors.New("password secret must be non-empty")
	}
	cookieBytes, err := resolver.Resolve(cfg.CookieSecretRef)
	if err != nil {
		return nil, fmt.Errorf("resolve password cookieSecretRef: %w", err)
	}
	aead, err := newCookieAEAD(cookieBytes, "password")
	if err != nil {
		return nil, err
	}
	loginPath := strings.TrimSpace(cfg.LoginPath)
	if loginPath == "" {
		loginPath = defaultPwdLoginPath
	}
	logoutPath := defaultLogoutPath
	if loginPath != defaultPwdLoginPath {
		logoutPath = strings.TrimRight(loginPath, "/") + "/logout"
	}
	secureCookie := false
	if po := strings.TrimSpace(cfg.PublicOrigin); po != "" {
		u, err := url.Parse(po)
		if err != nil || u.Host == "" {
			return nil, fmt.Errorf("invalid password publicOrigin %q", cfg.PublicOrigin)
		}
		secureCookie = strings.EqualFold(u.Scheme, "https")
	}
	title := strings.TrimSpace(cfg.Title)
	if title == "" {
		title = "Alcatraz"
	}
	ttl := cfg.SessionTTL.Duration
	if ttl <= 0 {
		ttl = defaultPwdTTL
	}
	pwdHash := sha256.Sum256([]byte(pwd))
	instanceID, err := randomToken(16)
	if err != nil {
		return nil, fmt.Errorf("generate password session instance ID: %w", err)
	}
	aad := []byte(
		"alcatraz-password-session-v2|" + instanceID + "|" + loginPath + "|" + title + "|" + hex.EncodeToString(
			pwdHash[:8],
		),
	)
	return &PasswordAuthenticator{
		cookieName: scopedCookie(
			pwdSessionCookie,
			cfg.PublicOrigin+"|"+loginPath+"|"+cfg.SecretRef.Name+"|"+cfg.SecretRef.Key,
		),
		publicOrigin: cfg.PublicOrigin,
		passwordHash: pwdHash,
		aead:         aead,
		sessionAAD:   aad,
		loginPath:    loginPath,
		logoutPath:   logoutPath,
		secureCookie: secureCookie,
		title:        title,
		sessionTTL:   ttl,
	}, nil
}

// ScopeCookie separates independent password listeners on the same browser host.
// Call once during construction, before publishing the handler.
func (p *PasswordAuthenticator) ScopeCookie(listener string) {
	p.cookieName = scopedCookie(pwdSessionCookie, p.cookieName+"|"+listener)
}

// Middleware wraps next with password/PIN login enforcement and strips the session cookie before
// forwarding upstream.
func (p *PasswordAuthenticator) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == p.loginPath {
			p.handleLogin(w, r)
			return
		}
		if r.URL.Path == p.logoutPath && r.Method == http.MethodPost {
			p.handleLogout(w, r)
			return
		}
		if _, ok := p.readSession(r); ok {
			StripSessionCookies(r)
			ctx := WithPrincipal(r.Context(), Principal{User: "password"})
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}
		returnTo := sanitizeReturnTo(r.URL.RequestURI())
		target := p.loginPath + "?returnTo=" + url.QueryEscape(returnTo)
		setNoStoreHeaders(w.Header())
		http.Redirect(w, r, target, http.StatusFound)
	})
}

func (p *PasswordAuthenticator) handleLogout(w http.ResponseWriter, r *http.Request) {
	setAuthPageHeaders(w.Header())
	if rejectCrossSite(w, r, "logout", p.publicOrigin) {
		return
	}
	if sess, ok := p.readSession(r); ok {
		p.revoker.Revoke(sess)
	}
	setAuthCookie(w, r, p.cookieName, "", p.secureCookie, -1)
	http.Redirect(w, r, p.loginPath, http.StatusFound)
}

func (p *PasswordAuthenticator) handleLogin(w http.ResponseWriter, r *http.Request) {
	setAuthPageHeaders(w.Header())

	if r.Method == http.MethodPost {
		_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(5 * time.Second))
		if rejectCrossSite(w, r, "login", p.publicOrigin) {
			return
		}
		if !p.allowLoginAttempt(r.RemoteAddr) {
			w.Header().Set("Retry-After", "10")
			http.Error(w, "too many login attempts", http.StatusTooManyRequests)
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		if err := r.ParseForm(); err != nil {
			http.Error(w, "invalid form submission", http.StatusBadRequest)
			return
		}
		got := sha256.Sum256([]byte(strings.TrimSpace(r.PostFormValue("password"))))
		returnTo := sanitizeReturnTo(r.PostFormValue("returnTo"))
		if subtle.ConstantTimeCompare(got[:], p.passwordHash[:]) != 1 {
			p.renderForm(w, returnTo, "Invalid password or PIN.", http.StatusUnauthorized)
			return
		}
		sess, err := p.revoker.Issue(p.sessionTTL)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		sealed, err := sealJSON(p.aead, sess, p.sessionAAD)
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		setAuthCookie(w, r, p.cookieName, sealed, p.secureCookie, int(p.sessionTTL.Seconds()))
		http.Redirect(w, r, returnTo, http.StatusFound)
		return
	}

	returnTo := sanitizeReturnTo(r.URL.Query().Get("returnTo"))
	p.renderForm(w, returnTo, "", http.StatusOK)
}

func (p *PasswordAuthenticator) allowLoginAttempt(remoteAddr string) bool {
	host := remoteAddr
	if h, _, err := net.SplitHostPort(remoteAddr); err == nil {
		host = h
	}
	now := time.Now()
	p.attemptMu.Lock()
	defer p.attemptMu.Unlock()
	if p.attempts == nil {
		p.attempts = make(map[string]*loginAttemptBucket)
	}
	// Global edge-independent login rate cap across all source IPs.
	p.globalBucket.roll(now)
	if p.globalBucket.count >= maxGlobalLoginAttempts {
		return false
	}

	b, ok := p.attempts[host]
	if !ok {
		if len(p.attempts) >= maxLoginAttemptEntries {
			maps.DeleteFunc(p.attempts, func(_ string, b *loginAttemptBucket) bool {
				return now.After(b.reset)
			})
		}
		// Enforce a strict hard bound on the map: fail closed rather than allowing unbounded
		// growth or evicting active rate-limited attackers.
		if len(p.attempts) >= maxLoginAttemptEntries {
			return false
		}
		b = &loginAttemptBucket{}
		p.attempts[host] = b
	}
	b.roll(now)
	if b.count >= maxLoginAttemptsPerIP {
		return false
	}
	b.count++
	p.globalBucket.count++
	return true
}

func (p *PasswordAuthenticator) renderForm(
	w http.ResponseWriter,
	returnTo, errMsg string,
	status int,
) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(status)
	var errHTML string
	if errMsg != "" {
		errHTML = `<p style="color:#dc2626;font-size:13px;margin:0 0 12px">` +
			html.EscapeString(errMsg) + `</p>`
	}
	_, _ = fmt.Fprintf(w, `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>%s</title>
<style>:root{color-scheme:light dark}body{font-family:system-ui,sans-serif;display:grid;place-items:center;min-height:100vh;margin:0;padding:16px}
form{width:100%%;max-width:340px;padding:24px;border:1px solid #8884;border-radius:12px}
input{width:100%%;box-sizing:border-box;padding:10px;border:1px solid #8886;border-radius:8px;margin:8px 0 14px;font-size:14px}
button{width:100%%;padding:10px;border:0;border-radius:8px;background:#0369a1;color:#fff;font-weight:600;cursor:pointer}</style>
</head><body><form method="POST" action="%s">
<h1 style="font-size:18px;margin:0 0 12px">%s</h1>%s
<input type="hidden" name="returnTo" value="%s">
<label for="password" style="font-size:13px">Password or PIN</label>
<input id="password" name="password" type="password" autocomplete="current-password" required autofocus>
<button type="submit">Continue</button></form></body></html>`,
		html.EscapeString(p.title),
		html.EscapeString(p.loginPath),
		html.EscapeString(p.title),
		errHTML,
		html.EscapeString(returnTo),
	)
}

// readSession returns the request's session if it is authentic, unexpired, and not revoked.
func (p *PasswordAuthenticator) readSession(r *http.Request) (sessionMeta, bool) {
	c, err := r.Cookie(p.cookieName)
	if err != nil {
		return sessionMeta{}, false
	}
	var sess sessionMeta
	if err := openJSON(p.aead, c.Value, p.sessionAAD, &sess); err != nil {
		return sessionMeta{}, false
	}
	return sess, p.revoker.Active(sess)
}
