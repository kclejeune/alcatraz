package auth

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/kclejeune/alcatraz/api/v1alpha1"
	"github.com/kclejeune/alcatraz/internal/secrets"
)

const (
	oidcSessionCookie    = "alcatraz_oidc_session"
	oidcStateCookie      = "alcatraz_oidc_state"
	defaultOIDCSessionTT = 8 * time.Hour
)

type oidcIdentityCtxKey struct{}

// OIDCIdentityFromContext returns the verified OIDC user identity attached by Middleware.
func OIDCIdentityFromContext(ctx context.Context) string {
	if v, ok := ctx.Value(oidcIdentityCtxKey{}).(string); ok {
		return v
	}
	return ""
}

type oidcStatePayload struct {
	State        string    `json:"state"`
	Nonce        string    `json:"nonce"`
	CodeVerifier string    `json:"verifier"`
	ReturnTo     string    `json:"returnTo"`
	ExpiresAt    time.Time `json:"exp"`
}

type oidcSessionPayload struct {
	Subject       string    `json:"sub"`
	Email         string    `json:"email,omitempty"`
	EmailVerified bool      `json:"email_verified,omitempty"`
	Groups        []string  `json:"groups,omitempty"`
	ExpiresAt     time.Time `json:"exp"`
}

// OIDCAuthenticator enforces OIDC Authorization Code + PKCE browser login with an encrypted
// session cookie and claim allowlists, backed by coreos/go-oidc and golang.org/x/oauth2.
type OIDCAuthenticator struct {
	cfg          *v1alpha1.OIDCAuthConfig
	callbackPath string
	secureCookie bool
	clientSecret string
	aead         cipher.AEAD
	stateAAD     []byte
	sessionAAD   []byte
	httpClient   *http.Client
	sessionTTL   time.Duration

	mu        sync.Mutex
	oauth2Cfg *oauth2.Config
	verifier  *oidc.IDTokenVerifier
}

// NewOIDCAuthenticator constructs an OIDCAuthenticator from config and resolved secrets.
func NewOIDCAuthenticator(
	cfg *v1alpha1.OIDCAuthConfig,
	resolver secrets.Resolver,
	httpClient *http.Client,
) (*OIDCAuthenticator, error) {
	if cfg == nil {
		return nil, errors.New("oidc auth config is required")
	}
	parsedRedirect, err := url.Parse(strings.TrimSpace(cfg.RedirectURL))
	if err != nil || parsedRedirect.Path == "" {
		return nil, fmt.Errorf("invalid oidc redirectURL %q", cfg.RedirectURL)
	}
	clientSecretBytes, err := resolver.Resolve(cfg.ClientSecretRef)
	if err != nil {
		return nil, fmt.Errorf("resolve oidc clientSecretRef: %w", err)
	}
	cookieSecretBytes, err := resolver.Resolve(cfg.CookieSecretRef)
	if err != nil {
		return nil, fmt.Errorf("resolve oidc cookieSecretRef: %w", err)
	}
	if len(bytes.TrimSpace(cookieSecretBytes)) < 16 {
		return nil, errors.New("oidc cookieSecretRef must be at least 16 bytes")
	}
	key := sha256.Sum256(cookieSecretBytes)
	block, err := aes.NewCipher(key[:])
	if err != nil {
		return nil, fmt.Errorf("init oidc cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("init oidc gcm: %w", err)
	}
	if httpClient == nil {
		httpClient = &http.Client{
			Timeout: 10 * time.Second,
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
	ttl := cfg.SessionTTL.Duration
	if ttl <= 0 {
		ttl = defaultOIDCSessionTT
	}
	scope := strings.TrimRight(cfg.Issuer, "/") + "|" + cfg.ClientID + "|" + cfg.RedirectURL
	return &OIDCAuthenticator{
		cfg:          cfg,
		callbackPath: parsedRedirect.Path,
		secureCookie: strings.EqualFold(parsedRedirect.Scheme, "https"),
		clientSecret: strings.TrimSpace(string(clientSecretBytes)),
		aead:         aead,
		stateAAD:     []byte("alcatraz-oidc-state-v1|" + scope),
		sessionAAD:   []byte("alcatraz-oidc-session-v1|" + scope),
		httpClient:   httpClient,
		sessionTTL:   ttl,
	}, nil
}

// Middleware wraps next with OIDC login enforcement and callback handling.
// It strips Alcatraz's OIDC session cookies before forwarding to next.
func (o *OIDCAuthenticator) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == o.callbackPath {
			o.handleCallback(w, r)
			return
		}
		if sess, err := o.readSession(r); err == nil && time.Now().UTC().Before(sess.ExpiresAt) {
			if err := o.checkClaims(sess); err != nil {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			stripOIDCCookies(r)
			ident := sess.Subject
			if sess.EmailVerified && strings.TrimSpace(sess.Email) != "" {
				ident = strings.TrimSpace(sess.Email)
			}
			ctx := context.WithValue(r.Context(), oidcIdentityCtxKey{}, ident)
			ctx = WithPrincipal(ctx, Principal{
				User:   ident,
				Groups: append([]string(nil), sess.Groups...),
			})
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}
		o.startLogin(w, r)
	})
}

func (o *OIDCAuthenticator) discover(
	ctx context.Context,
) (*oauth2.Config, *oidc.IDTokenVerifier, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.oauth2Cfg != nil && o.verifier != nil {
		return o.oauth2Cfg, o.verifier, nil
	}

	clientCtx := oidc.ClientContext(ctx, o.httpClient)
	provider, err := oidc.NewProvider(clientCtx, strings.TrimRight(o.cfg.Issuer, "/"))
	if err != nil {
		return nil, nil, fmt.Errorf("oidc discovery: %w", err)
	}
	ep := provider.Endpoint()
	var disc struct {
		JWKSURL string `json:"jwks_uri"`
	}
	_ = provider.Claims(&disc)
	for _, raw := range []string{ep.AuthURL, ep.TokenURL, disc.JWKSURL} {
		if raw == "" {
			continue
		}
		if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(raw)), "https://") {
			return nil, nil, fmt.Errorf("oidc discovery endpoint %q must use https://", raw)
		}
	}

	scopes := o.cfg.Scopes
	if len(scopes) == 0 {
		scopes = []string{oidc.ScopeOpenID, "profile", "email"}
	}
	o.oauth2Cfg = &oauth2.Config{
		ClientID:     o.cfg.ClientID,
		ClientSecret: o.clientSecret,
		Endpoint:     ep,
		RedirectURL:  o.cfg.RedirectURL,
		Scopes:       scopes,
	}
	o.verifier = provider.Verifier(&oidc.Config{
		ClientID: o.cfg.ClientID,
	})
	return o.oauth2Cfg, o.verifier, nil
}

func (o *OIDCAuthenticator) startLogin(w http.ResponseWriter, r *http.Request) {
	oauth2Cfg, _, err := o.discover(r.Context())
	if err != nil {
		http.Error(w, "oidc discovery unavailable", http.StatusBadGateway)
		return
	}
	state, err := randomToken(24)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	nonce, err := randomToken(24)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	verifier := oauth2.GenerateVerifier()

	returnTo := sanitizeReturnTo(r.URL.RequestURI())
	sealed, err := o.seal(oidcStatePayload{
		State:        state,
		Nonce:        nonce,
		CodeVerifier: verifier,
		ReturnTo:     returnTo,
		ExpiresAt:    time.Now().UTC().Add(10 * time.Minute),
	}, o.stateAAD)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     oidcStateCookie,
		Value:    sealed,
		Path:     "/",
		HttpOnly: true,
		Secure:   r.TLS != nil || o.secureCookie,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   600,
	})

	authURL := oauth2Cfg.AuthCodeURL(
		state,
		oidc.Nonce(nonce),
		oauth2.S256ChallengeOption(verifier),
	)
	http.Redirect(w, r, authURL, http.StatusFound)
}

func (o *OIDCAuthenticator) handleCallback(w http.ResponseWriter, r *http.Request) {
	oauth2Cfg, verifier, err := o.discover(r.Context())
	if err != nil {
		http.Error(w, "oidc discovery unavailable", http.StatusBadGateway)
		return
	}
	stateCookie, err := r.Cookie(oidcStateCookie)
	if err != nil {
		http.Error(w, "missing oidc state cookie", http.StatusBadRequest)
		return
	}
	var st oidcStatePayload
	if err := o.open(
		stateCookie.Value,
		o.stateAAD,
		&st,
	); err != nil ||
		time.Now().UTC().After(st.ExpiresAt) {
		http.Error(w, "invalid or expired oidc state", http.StatusBadRequest)
		return
	}
	gotState := r.URL.Query().Get("state")
	if st.State == "" || subtle.ConstantTimeCompare([]byte(gotState), []byte(st.State)) != 1 {
		http.Error(w, "oidc state mismatch", http.StatusBadRequest)
		return
	}
	code := r.URL.Query().Get("code")
	if code == "" {
		http.Error(w, "missing authorization code", http.StatusBadRequest)
		return
	}

	oauthCtx := context.WithValue(r.Context(), oauth2.HTTPClient, o.httpClient)
	token, err := oauth2Cfg.Exchange(oauthCtx, code, oauth2.VerifierOption(st.CodeVerifier))
	if err != nil {
		http.Error(w, "token exchange failed", http.StatusUnauthorized)
		return
	}
	rawIDToken, ok := token.Extra("id_token").(string)
	if !ok || rawIDToken == "" {
		http.Error(w, "missing id_token", http.StatusUnauthorized)
		return
	}

	idToken, err := verifier.Verify(oidc.ClientContext(r.Context(), o.httpClient), rawIDToken)
	if err != nil || idToken.Subject == "" {
		http.Error(w, "invalid id_token", http.StatusUnauthorized)
		return
	}
	if st.Nonce == "" ||
		subtle.ConstantTimeCompare([]byte(idToken.Nonce), []byte(st.Nonce)) != 1 {
		http.Error(w, "invalid id_token nonce", http.StatusUnauthorized)
		return
	}

	var claims struct {
		Email         string   `json:"email"`
		EmailVerified bool     `json:"email_verified"`
		Groups        []string `json:"groups"`
	}
	if err := idToken.Claims(&claims); err != nil {
		http.Error(w, "invalid id_token claims", http.StatusUnauthorized)
		return
	}

	sess := oidcSessionPayload{
		Subject:       idToken.Subject,
		Email:         claims.Email,
		EmailVerified: claims.EmailVerified,
		Groups:        claims.Groups,
		ExpiresAt:     time.Now().UTC().Add(o.sessionTTL),
	}
	if err := o.checkClaims(&sess); err != nil {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	sealed, err := o.seal(sess, o.sessionAAD)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     oidcStateCookie,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   r.TLS != nil || o.secureCookie,
		MaxAge:   -1,
	})
	http.SetCookie(w, &http.Cookie{
		Name:     oidcSessionCookie,
		Value:    sealed,
		Path:     "/",
		HttpOnly: true,
		Secure:   r.TLS != nil || o.secureCookie,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   int(o.sessionTTL.Seconds()),
	})
	http.Redirect(w, r, sanitizeReturnTo(st.ReturnTo), http.StatusFound)
}

func (o *OIDCAuthenticator) readSession(r *http.Request) (*oidcSessionPayload, error) {
	c, err := r.Cookie(oidcSessionCookie)
	if err != nil {
		return nil, err
	}
	var sess oidcSessionPayload
	if err := o.open(c.Value, o.sessionAAD, &sess); err != nil {
		return nil, err
	}
	if strings.TrimSpace(sess.Subject) == "" {
		return nil, errors.New("empty oidc session subject")
	}
	return &sess, nil
}

func (o *OIDCAuthenticator) checkClaims(sess *oidcSessionPayload) error {
	if len(o.cfg.AllowedEmails) == 0 && len(o.cfg.AllowedDomains) == 0 &&
		len(o.cfg.AllowedGroups) == 0 {
		return nil
	}
	if sess.EmailVerified {
		email := strings.ToLower(strings.TrimSpace(sess.Email))
		for _, allowed := range o.cfg.AllowedEmails {
			if email != "" && email == strings.ToLower(strings.TrimSpace(allowed)) {
				return nil
			}
		}
		if parts := strings.SplitN(email, "@", 2); len(parts) == 2 {
			domain := parts[1]
			for _, allowed := range o.cfg.AllowedDomains {
				if domain == strings.ToLower(strings.TrimSpace(allowed)) {
					return nil
				}
			}
		}
	}
	for _, g := range sess.Groups {
		for _, allowed := range o.cfg.AllowedGroups {
			if g == allowed {
				return nil
			}
		}
	}
	return errors.New("oidc identity not in allowed claims")
}

func (o *OIDCAuthenticator) seal(v any, aad []byte) (string, error) {
	plain, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	nonce := make([]byte, o.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return "", err
	}
	ct := o.aead.Seal(nonce, nonce, plain, aad)
	return base64.RawURLEncoding.EncodeToString(ct), nil
}

func (o *OIDCAuthenticator) open(encoded string, aad []byte, dst any) error {
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return err
	}
	if len(raw) < o.aead.NonceSize() {
		return errors.New("ciphertext too short")
	}
	nonce, ct := raw[:o.aead.NonceSize()], raw[o.aead.NonceSize():]
	plain, err := o.aead.Open(nil, nonce, ct, aad)
	if err != nil {
		return err
	}
	return json.Unmarshal(plain, dst)
}

func sanitizeReturnTo(raw string) string {
	if !strings.HasPrefix(raw, "/") || strings.HasPrefix(raw, "//") ||
		strings.HasPrefix(raw, "/\\") {
		return "/"
	}
	for i := range len(raw) {
		if raw[i] < 0x20 || raw[i] == 0x7f || raw[i] == '\\' {
			return "/"
		}
	}
	return raw
}

func randomToken(n int) (string, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(rand.Reader, b); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(b), nil
}

func stripOIDCCookies(r *http.Request) {
	cookies := r.Cookies()
	if len(cookies) == 0 {
		return
	}
	r.Header.Del("Cookie")
	for _, c := range cookies {
		if c.Name == oidcSessionCookie || c.Name == oidcStateCookie {
			continue
		}
		r.AddCookie(c)
	}
}
