package auth

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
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
	pwdSessionCookie    = "alcatraz_pwd_session"
	defaultPwdLoginPath = "/_alcatraz/login"
	defaultPwdTTL       = 8 * time.Hour
)

type pwdSessionPayload struct {
	ExpiresAt time.Time `json:"exp"`
}

type loginAttemptBucket struct {
	count int
	reset time.Time
}

// PasswordAuthenticator guards an HTTP/HTTPS route with a lightweight PIN or password login form
// and an AES-256-GCM encrypted session cookie.
type PasswordAuthenticator struct {
	passwordHash [32]byte
	aead         cipher.AEAD
	sessionAAD   []byte
	loginPath    string
	title        string
	sessionTTL   time.Duration

	attemptMu sync.Mutex
	attempts  map[string]*loginAttemptBucket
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
	if len(bytes.TrimSpace(cookieBytes)) < 16 {
		return nil, errors.New("password cookieSecretRef must be at least 16 bytes")
	}
	key := sha256.Sum256(cookieBytes)
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, fmt.Errorf("init password cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("init password gcm: %w", err)
	}
	loginPath := strings.TrimSpace(cfg.LoginPath)
	if loginPath == "" {
		loginPath = defaultPwdLoginPath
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
	aad := []byte(
		"alcatraz-password-session-v1|" + loginPath + "|" + title + "|" + hex.EncodeToString(
			pwdHash[:8],
		),
	)
	return &PasswordAuthenticator{
		passwordHash: pwdHash,
		aead:         aead,
		sessionAAD:   aad,
		loginPath:    loginPath,
		title:        title,
		sessionTTL:   ttl,
	}, nil
}

// Middleware wraps next with password/PIN login enforcement and strips the session cookie before
// forwarding upstream.
func (p *PasswordAuthenticator) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == p.loginPath {
			p.handleLogin(w, r)
			return
		}
		if p.hasValidSession(r) {
			stripPasswordCookie(r)
			ctx := WithPrincipal(r.Context(), Principal{User: "password"})
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}
		returnTo := sanitizeReturnTo(r.URL.RequestURI())
		target := p.loginPath + "?returnTo=" + url.QueryEscape(returnTo)
		http.Redirect(w, r, target, http.StatusFound)
	})
}

func (p *PasswordAuthenticator) handleLogin(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")

	if r.Method == http.MethodPost {
		_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(5 * time.Second))
		if strings.EqualFold(r.Header.Get("Sec-Fetch-Site"), "cross-site") {
			http.Error(w, "cross-site login rejected", http.StatusForbidden)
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
		sealed, err := p.seal(pwdSessionPayload{
			ExpiresAt: time.Now().UTC().Add(p.sessionTTL),
		})
		if err != nil {
			http.Error(w, "internal error", http.StatusInternalServerError)
			return
		}
		http.SetCookie(w, &http.Cookie{
			Name:     pwdSessionCookie,
			Value:    sealed,
			Path:     "/",
			HttpOnly: true,
			Secure:   r.TLS != nil,
			SameSite: http.SameSiteLaxMode,
			MaxAge:   int(p.sessionTTL.Seconds()),
		})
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
	if len(p.attempts) > 1024 {
		for k, b := range p.attempts {
			if now.After(b.reset) {
				delete(p.attempts, k)
			}
		}
	}
	b, ok := p.attempts[host]
	if !ok || now.After(b.reset) {
		p.attempts[host] = &loginAttemptBucket{
			count: 1,
			reset: now.Add(10 * time.Second),
		}
		return true
	}
	if b.count >= 10 {
		return false
	}
	b.count++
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

func (p *PasswordAuthenticator) hasValidSession(r *http.Request) bool {
	c, err := r.Cookie(pwdSessionCookie)
	if err != nil {
		return false
	}
	var sess pwdSessionPayload
	if err := p.open(c.Value, &sess); err != nil {
		return false
	}
	return time.Now().UTC().Before(sess.ExpiresAt)
}

func (p *PasswordAuthenticator) seal(v pwdSessionPayload) (string, error) {
	plain, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, p.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	ct := p.aead.Seal(nonce, nonce, plain, p.sessionAAD)
	return base64.RawURLEncoding.EncodeToString(ct), nil
}

func (p *PasswordAuthenticator) open(encoded string, dst *pwdSessionPayload) error {
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return err
	}
	if len(raw) < p.aead.NonceSize() {
		return errors.New("ciphertext too short")
	}
	nonce, ct := raw[:p.aead.NonceSize()], raw[p.aead.NonceSize():]
	plain, err := p.aead.Open(nil, nonce, ct, p.sessionAAD)
	if err != nil {
		return err
	}
	return json.Unmarshal(plain, dst)
}

// StripSessionCookies removes all reserved Alcatraz session/state cookies before forwarding
// upstream so no sibling passthrough route can leak session cookies across ports.
func StripSessionCookies(r *http.Request) {
	if len(r.Header.Values("Cookie")) == 0 {
		return
	}
	cookies := r.Cookies()
	r.Header.Del("Cookie")
	for _, c := range cookies {
		if c.Name == pwdSessionCookie || c.Name == oidcSessionCookie || c.Name == oidcStateCookie {
			continue
		}
		r.AddCookie(c)
	}
}

func stripPasswordCookie(r *http.Request) {
	StripSessionCookies(r)
}
