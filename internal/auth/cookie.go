package auth

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

const maxRevokedSessions = 4096

// sessionMeta is the lifecycle metadata embedded in every sealed session cookie.
type sessionMeta struct {
	IssuedAt  time.Time `json:"iat"`
	SessionID string    `json:"jti"`
	Epoch     uint64    `json:"epoch,omitempty"`
	ExpiresAt time.Time `json:"exp"`
}

// sessionRevoker issues session metadata and tracks explicitly logged-out sessions until they
// expire, bounded in size so an attacker cannot exhaust memory by repeatedly logging in and out.
type sessionRevoker struct {
	mu      sync.Mutex
	revoked map[string]time.Time // session ID -> expiry
	epoch   uint64
}

// Issue returns metadata for a new session valid for ttl in the current revocation epoch.
func (r *sessionRevoker) Issue(ttl time.Duration) (sessionMeta, error) {
	id, err := randomToken(16)
	if err != nil {
		return sessionMeta{}, err
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	now := time.Now().UTC()
	return sessionMeta{IssuedAt: now, SessionID: id, Epoch: r.epoch, ExpiresAt: now.Add(ttl)}, nil
}

// Active reports whether a session is identified, unexpired, from the current epoch, and not
// logged out.
func (r *sessionRevoker) Active(m sessionMeta) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.activeLocked(m)
}

func (r *sessionRevoker) activeLocked(m sessionMeta) bool {
	if m.SessionID == "" || m.Epoch != r.epoch || !time.Now().Before(m.ExpiresAt) {
		return false
	}
	_, revoked := r.revoked[m.SessionID]
	return !revoked
}

// Revoke permanently deactivates a session. Sessions that are already inactive are ignored.
func (r *sessionRevoker) Revoke(m sessionMeta) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !r.activeLocked(m) {
		return
	}
	if len(r.revoked) >= maxRevokedSessions {
		now := time.Now()
		maps.DeleteFunc(r.revoked, func(_ string, exp time.Time) bool { return !now.Before(exp) })
	}
	// At capacity, invalidate every session from the current epoch. Evicting a live revocation
	// would make a previously logged-out cookie usable again.
	if len(r.revoked) >= maxRevokedSessions {
		r.epoch++
		clear(r.revoked)
		return
	}
	if r.revoked == nil {
		r.revoked = make(map[string]time.Time)
	}
	r.revoked[m.SessionID] = m.ExpiresAt
}

// setAuthCookie sets a host-wide HttpOnly cookie, marked Secure when the request arrived over TLS
// or secure is set (the public origin is https). A negative maxAge deletes the cookie.
func setAuthCookie(
	w http.ResponseWriter,
	r *http.Request,
	name, value string,
	secure bool,
	maxAge int,
) {
	http.SetCookie(w, &http.Cookie{
		Name:     name,
		Value:    value,
		Path:     "/",
		HttpOnly: true,
		Secure:   r.TLS != nil || secure,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   maxAge,
	})
}

func setNoStoreHeaders(h http.Header) {
	h.Set("Cache-Control", "no-store")
	h.Set("Pragma", "no-cache")
}

// setAuthPageHeaders hardens responses from the login and logout endpoints.
func setAuthPageHeaders(h http.Header) {
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	setNoStoreHeaders(h)
}

// SameOrigin checks browser-supplied signals against the configured public origin,
// never against client-controlled forwarding headers. Non-browser clients may omit both.
func SameOrigin(r *http.Request, publicURL string) bool {
	site := strings.ToLower(strings.TrimSpace(r.Header.Get("Sec-Fetch-Site")))
	if site != "" && site != "same-origin" && site != "none" {
		return false
	}
	origins := r.Header.Values("Origin")
	if len(origins) == 0 {
		return true
	}
	if len(origins) != 1 {
		return false
	}
	scheme, host := "http", r.Host
	if r.TLS != nil {
		scheme = "https"
	}
	if publicURL != "" {
		u, err := url.Parse(publicURL)
		if err != nil || u.Host == "" {
			return false
		}
		scheme, host = u.Scheme, u.Host
	}
	// Browsers omit the default port when serializing an origin.
	if (scheme == "https" && strings.HasSuffix(host, ":443")) ||
		(scheme == "http" && strings.HasSuffix(host, ":80")) {
		host = host[:strings.LastIndexByte(host, ':')]
	}
	return strings.EqualFold(origins[0], scheme+"://"+host)
}

func rejectCrossSite(w http.ResponseWriter, r *http.Request, action, publicURL string) bool {
	if SameOrigin(r, publicURL) {
		return false
	}
	http.Error(w, "cross-origin "+action+" rejected", http.StatusForbidden)
	return true
}

func scopedCookie(base, scope string) string {
	hash := sha256.Sum256([]byte(scope))
	return base + "_" + base64.RawURLEncoding.EncodeToString(hash[:16])
}

func reservedCookie(name string) bool {
	for _, base := range []string{pwdSessionCookie, oidcSessionCookie, oidcStateCookie} {
		if name == base || strings.HasPrefix(name, base+"_") {
			return true
		}
	}
	return false
}

// StripAuthSetCookies prevents upstream responses from replacing host-wide auth cookies.
func StripAuthSetCookies(h http.Header) {
	values := h.Values("Set-Cookie")
	h.Del("Set-Cookie")
	for _, v := range values {
		name, _, _ := strings.Cut(v, "=")
		if !reservedCookie(strings.TrimSpace(name)) {
			h.Add("Set-Cookie", v)
		}
	}
}

// newCookieAEAD derives an AES-256-GCM AEAD from a cookie secret. label prefixes errors (e.g.
// "oidc" or "password").
func newCookieAEAD(secret []byte, label string) (cipher.AEAD, error) {
	if len(bytes.TrimSpace(secret)) < 16 {
		return nil, fmt.Errorf("%s cookieSecretRef must be at least 16 bytes", label)
	}
	key := sha256.Sum256(secret)
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, fmt.Errorf("init %s cipher: %w", label, err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("init %s gcm: %w", label, err)
	}
	return aead, nil
}

// sealJSON JSON-encodes v and seals it with a random nonce, returning base64url(nonce||ct).
func sealJSON(aead cipher.AEAD, v any, aad []byte) (string, error) {
	plain, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	ct := aead.Seal(nonce, nonce, plain, aad)
	return base64.RawURLEncoding.EncodeToString(ct), nil
}

// openJSON reverses sealJSON, authenticating with aad and decoding the plaintext into dst.
func openJSON(aead cipher.AEAD, encoded string, aad []byte, dst any) error {
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return err
	}
	ns := aead.NonceSize()
	if len(raw) < ns {
		return errors.New("ciphertext too short")
	}
	plain, err := aead.Open(nil, raw[:ns], raw[ns:], aad)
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
	kept := make([]string, 0, len(cookies))
	for _, c := range cookies {
		if reservedCookie(c.Name) {
			continue
		}
		if s := c.String(); s != "" {
			kept = append(kept, s)
		}
	}
	r.Header.Del("Cookie")
	if len(kept) > 0 {
		r.Header.Set("Cookie", strings.Join(kept, "; "))
	}
}

// newHTTPSOnlyClient returns an HTTP client that follows at most 5 redirects, all of which must
// stay on https.
func newHTTPSOnlyClient(timeout time.Duration) *http.Client {
	return &http.Client{
		Timeout: timeout,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("stopped after 5 redirects")
			}
			if !strings.EqualFold(req.URL.Scheme, "https") {
				return errors.New("refusing redirect to non-https URL")
			}
			return nil
		},
	}
}
