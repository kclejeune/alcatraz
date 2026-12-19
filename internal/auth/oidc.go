package auth

import (
	"context"
	"crypto/cipher"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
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
	sessionMeta
	Subject       string   `json:"sub"`
	Email         string   `json:"email,omitempty"`
	EmailVerified bool     `json:"email_verified,omitempty"`
	Groups        []string `json:"groups,omitempty"`
}

// OIDCClient holds the resolved secrets, shared OIDC provider discovery/JWKS cache, and session
// revocation state for a reusable instance-level OIDC client declared in spec.oidcClients.
type OIDCClient struct {
	cfg          v1alpha1.OIDCClientConfig
	clientSecret string
	aead         cipher.AEAD
	httpClient   *http.Client
	instanceID   string
	revoker      sessionRevoker

	mu           sync.Mutex
	provider     *oidc.Provider
	pending      chan struct{}
	retryAt      time.Time
	discoveryErr error
	endpoint     oauth2.Endpoint
}

// NewOIDCClient resolves credentials and constructs a reusable instance-level OIDCClient.
func NewOIDCClient(
	cfg v1alpha1.OIDCClientConfig,
	resolver secrets.Resolver,
	httpClient *http.Client,
) (*OIDCClient, error) {
	if !v1alpha1.ValidOIDCIssuer(cfg.Issuer) || strings.TrimSpace(cfg.ClientID) == "" {
		return nil, errors.New("invalid OIDC issuer or client ID")
	}
	clientSecretBytes, err := resolver.Resolve(cfg.ClientSecretRef)
	if err != nil {
		return nil, fmt.Errorf("resolve oidc clientSecretRef: %w", err)
	}
	cookieSecretBytes, err := resolver.Resolve(cfg.CookieSecretRef)
	if err != nil {
		return nil, fmt.Errorf("resolve oidc cookieSecretRef: %w", err)
	}
	aead, err := newCookieAEAD(cookieSecretBytes, "oidc")
	if err != nil {
		return nil, err
	}
	if httpClient == nil {
		httpClient = newHTTPSOnlyClient(10 * time.Second)
	}
	instanceID, err := randomToken(16)
	if err != nil {
		return nil, fmt.Errorf("generate oidc session instance ID: %w", err)
	}
	return &OIDCClient{
		cfg:          cfg,
		clientSecret: strings.TrimSpace(string(clientSecretBytes)),
		aead:         aead,
		httpClient:   httpClient,
		instanceID:   instanceID,
	}, nil
}

// BuildOIDCClients resolves and constructs all named instance-level OIDC clients for a Cell.
func BuildOIDCClients(
	configs map[string]v1alpha1.OIDCClientConfig,
	resolver secrets.Resolver,
	httpClient *http.Client,
) (map[string]*OIDCClient, error) {
	if len(configs) == 0 {
		return nil, nil
	}
	clients := make(map[string]*OIDCClient, len(configs))
	for name, cfg := range configs {
		cli, err := NewOIDCClient(cfg, resolver, httpClient)
		if err != nil {
			return nil, fmt.Errorf("oidc client %q: %w", name, err)
		}
		clients[name] = cli
	}
	return clients, nil
}

func (c *OIDCClient) discover(ctx context.Context) (*oidc.Provider, oauth2.Endpoint, error) {
	c.mu.Lock()
	if c.provider != nil || time.Now().Before(c.retryAt) {
		defer c.mu.Unlock()
		return c.provider, c.endpoint, c.discoveryErr
	}
	if c.pending == nil {
		c.pending = make(chan struct{})
		go c.loadProvider(context.WithoutCancel(ctx))
	}
	done := c.pending
	c.mu.Unlock()
	select {
	case <-ctx.Done():
		return nil, oauth2.Endpoint{}, ctx.Err()
	case <-done:
		c.mu.Lock()
		defer c.mu.Unlock()
		return c.provider, c.endpoint, c.discoveryErr
	}
}

func (c *OIDCClient) loadProvider(parent context.Context) {
	ctx, cancel := context.WithTimeout(parent, 10*time.Second)
	defer cancel()
	provider, endpoint, err := c.fetchProvider(ctx)
	c.mu.Lock()
	defer c.mu.Unlock()
	c.provider, c.endpoint, c.discoveryErr = provider, endpoint, err
	if err != nil {
		c.retryAt = time.Now().Add(5 * time.Second)
	}
	close(c.pending)
	c.pending = nil
}

func (c *OIDCClient) fetchProvider(ctx context.Context) (*oidc.Provider, oauth2.Endpoint, error) {
	clientCtx := oidc.ClientContext(ctx, c.httpClient)
	provider, err := oidc.NewProvider(clientCtx, strings.TrimRight(c.cfg.Issuer, "/"))
	if err != nil {
		return nil, oauth2.Endpoint{}, fmt.Errorf("oidc discovery: %w", err)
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
			return nil, oauth2.Endpoint{}, fmt.Errorf(
				"oidc discovery endpoint %q must use https://",
				raw,
			)
		}
	}
	return provider, ep, nil
}

// NewAuthenticator creates a route- or UI-scoped OIDCAuthenticator backed by this shared client.
func (c *OIDCClient) NewAuthenticator(
	override *v1alpha1.OIDCAuthConfig,
) (*OIDCAuthenticator, error) {
	effective := c.cfg.Merge(override)
	parsedRedirect, err := url.Parse(strings.TrimSpace(effective.RedirectURL))
	if err != nil || !v1alpha1.ValidOIDCRedirect(effective.RedirectURL) {
		return nil, fmt.Errorf("invalid oidc redirectURL %q", effective.RedirectURL)
	}
	ttl := effective.SessionTTL.Duration
	if ttl <= 0 {
		ttl = defaultOIDCSessionTT
	}
	scope := strings.TrimRight(
		effective.Issuer,
		"/",
	) + "|" + effective.ClientID + "|" + effective.RedirectURL
	return &OIDCAuthenticator{
		cfg:           effective,
		sessionCookie: scopedCookie(oidcSessionCookie, scope+"|"+effective.ClientRef),
		client:        c,
		callbackPath:  parsedRedirect.Path,
		secureCookie:  strings.EqualFold(parsedRedirect.Scheme, "https"),
		stateAAD:      []byte("alcatraz-oidc-state-v2|" + effective.ClientRef + "|" + scope),
		sessionAAD:    []byte("alcatraz-oidc-session-v2|" + c.instanceID + "|" + scope),
		sessionTTL:    ttl,
	}, nil
}

// OIDCAuthenticator enforces OIDC Authorization Code + PKCE browser login with an encrypted
// session cookie and claim allowlists, backed by coreos/go-oidc and golang.org/x/oauth2.
type OIDCAuthenticator struct {
	sessionCookie string
	cfg           *v1alpha1.OIDCAuthConfig
	client        *OIDCClient
	callbackPath  string
	secureCookie  bool
	stateAAD      []byte
	sessionAAD    []byte
	sessionTTL    time.Duration

	mu        sync.Mutex
	oauth2Cfg *oauth2.Config
	verifier  *oidc.IDTokenVerifier
}

// NewOIDCAuthenticatorWithClients constructs an OIDCAuthenticator, reusing a pre-built instance
// client from clients when cfg.ClientRef is set or building an inline client otherwise.
func NewOIDCAuthenticatorWithClients(
	cfg *v1alpha1.OIDCAuthConfig,
	clients map[string]*OIDCClient,
	resolver secrets.Resolver,
	httpClient *http.Client,
) (*OIDCAuthenticator, error) {
	if cfg == nil {
		return nil, errors.New("oidc auth config is required")
	}
	if ref := strings.TrimSpace(cfg.ClientRef); ref != "" {
		cli, ok := clients[ref]
		if !ok {
			return nil, fmt.Errorf("unknown oidc clientRef %q", ref)
		}
		return cli.NewAuthenticator(cfg)
	}
	return NewOIDCAuthenticator(cfg, resolver, httpClient)
}

// NewOIDCAuthenticator constructs an OIDCAuthenticator from inline config and resolved secrets.
func NewOIDCAuthenticator(
	cfg *v1alpha1.OIDCAuthConfig,
	resolver secrets.Resolver,
	httpClient *http.Client,
) (*OIDCAuthenticator, error) {
	if cfg == nil {
		return nil, errors.New("oidc auth config is required")
	}
	if ref := strings.TrimSpace(cfg.ClientRef); ref != "" {
		return nil, fmt.Errorf("oidc clientRef %q requires instance-level oidcClients", ref)
	}
	cli, err := NewOIDCClient(v1alpha1.OIDCClientConfig{
		Issuer:          cfg.Issuer,
		ClientID:        cfg.ClientID,
		ClientSecretRef: cfg.ClientSecretRef,
		RedirectURL:     cfg.RedirectURL,
		Scopes:          cfg.Scopes,
		CookieSecretRef: cfg.CookieSecretRef,
		SessionTTL:      cfg.SessionTTL,
		AllowedEmails:   cfg.AllowedEmails,
		AllowedDomains:  cfg.AllowedDomains,
		AllowedGroups:   cfg.AllowedGroups,
	}, resolver, httpClient)
	if err != nil {
		return nil, err
	}
	return cli.NewAuthenticator(cfg)
}

// IsolateAdmin separates both login state and sessions from data routes even when
// they use identical client credentials and callback URLs. Call before serving.
func (o *OIDCAuthenticator) IsolateAdmin() {
	o.sessionAAD = append([]byte("admin|"), o.sessionAAD...)
	o.stateAAD = append([]byte("admin|"), o.stateAAD...)
	o.sessionCookie = scopedCookie(oidcSessionCookie, o.sessionCookie+"|admin")
}

// ScopeInlineCookie separates inline clients that have independent session keys.
func (o *OIDCAuthenticator) ScopeInlineCookie(listener string) {
	if o.cfg.ClientRef == "" {
		o.sessionCookie = scopedCookie(oidcSessionCookie, o.sessionCookie+"|"+listener)
	}
}

// Middleware wraps next with OIDC login enforcement and callback handling.
// It strips Alcatraz's OIDC session cookies before forwarding to next.
func (o *OIDCAuthenticator) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == o.callbackPath {
			o.handleCallback(w, r)
			return
		}
		if (r.URL.Path == defaultLogoutPath || r.URL.Path == strings.TrimRight(o.callbackPath, "/")+"/logout") &&
			r.Method == http.MethodPost {
			o.handleLogout(w, r)
			return
		}
		if sess, ok := o.readSession(r); ok {
			if err := o.checkClaims(sess); err != nil {
				http.Error(w, "forbidden", http.StatusForbidden)
				return
			}
			StripSessionCookies(r)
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

func (o *OIDCAuthenticator) handleLogout(w http.ResponseWriter, r *http.Request) {
	setAuthPageHeaders(w.Header())
	if rejectCrossSite(w, r, "logout", o.cfg.RedirectURL) {
		return
	}
	if sess, ok := o.readSession(r); ok {
		o.client.revoker.Revoke(sess.sessionMeta)
	}
	setAuthCookie(w, r, o.sessionCookie, "", o.secureCookie, -1)
	w.WriteHeader(http.StatusNoContent)
}

func (o *OIDCAuthenticator) discover(
	ctx context.Context,
) (*oauth2.Config, *oidc.IDTokenVerifier, error) {
	provider, ep, err := o.client.discover(ctx)
	if err != nil {
		return nil, nil, err
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.oauth2Cfg != nil && o.verifier != nil {
		return o.oauth2Cfg, o.verifier, nil
	}

	scopes := o.cfg.Scopes
	if len(scopes) == 0 {
		scopes = []string{oidc.ScopeOpenID, "profile", "email"}
	}
	o.oauth2Cfg = &oauth2.Config{
		ClientID:     o.cfg.ClientID,
		ClientSecret: o.client.clientSecret,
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
	setNoStoreHeaders(w.Header())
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
	sealed, err := sealJSON(o.client.aead, oidcStatePayload{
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

	// Keep concurrent login flows independent without accumulating unbounded cookies.
	pending := 0
	for _, cookie := range r.Cookies() {
		if strings.HasPrefix(cookie.Name, oidcStateCookie+"_") {
			pending++
			if pending >= 8 {
				setAuthCookie(w, r, cookie.Name, "", o.secureCookie, -1)
			}
		}
	}
	setAuthCookie(w, r, scopedCookie(oidcStateCookie, state), sealed, o.secureCookie, 600)

	authURL := oauth2Cfg.AuthCodeURL(
		state,
		oidc.Nonce(nonce),
		oauth2.S256ChallengeOption(verifier),
	)
	http.Redirect(w, r, authURL, http.StatusFound)
}

func (o *OIDCAuthenticator) handleCallback(w http.ResponseWriter, r *http.Request) {
	setNoStoreHeaders(w.Header())
	oauth2Cfg, verifier, err := o.discover(r.Context())
	if err != nil {
		http.Error(w, "oidc discovery unavailable", http.StatusBadGateway)
		return
	}
	gotState := r.URL.Query().Get("state")
	stateCookie, err := r.Cookie(scopedCookie(oidcStateCookie, gotState))
	if err != nil {
		http.Error(w, "missing oidc state cookie", http.StatusBadRequest)
		return
	}
	var st oidcStatePayload
	if err := openJSON(o.client.aead, stateCookie.Value, o.stateAAD, &st); err != nil ||
		time.Now().UTC().After(st.ExpiresAt) {
		http.Error(w, "invalid or expired oidc state", http.StatusBadRequest)
		return
	}

	if st.State == "" || subtle.ConstantTimeCompare([]byte(gotState), []byte(st.State)) != 1 {
		http.Error(w, "oidc state mismatch", http.StatusBadRequest)
		return
	}
	code := r.URL.Query().Get("code")
	if code == "" {
		http.Error(w, "missing authorization code", http.StatusBadRequest)
		return
	}

	oauthCtx := context.WithValue(r.Context(), oauth2.HTTPClient, o.client.httpClient)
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

	idToken, err := verifier.Verify(
		oidc.ClientContext(r.Context(), o.client.httpClient),
		rawIDToken,
	)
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

	meta, err := o.client.revoker.Issue(o.sessionTTL)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	sess := oidcSessionPayload{
		sessionMeta:   meta,
		Subject:       idToken.Subject,
		Email:         claims.Email,
		EmailVerified: claims.EmailVerified,
		Groups:        claims.Groups,
	}
	if err := o.checkClaims(&sess); err != nil {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	sealed, err := sealJSON(o.client.aead, sess, o.sessionAAD)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	setAuthCookie(w, r, stateCookie.Name, "", o.secureCookie, -1)
	setAuthCookie(w, r, o.sessionCookie, sealed, o.secureCookie, int(o.sessionTTL.Seconds()))
	http.Redirect(w, r, sanitizeReturnTo(st.ReturnTo), http.StatusFound)
}

// readSession returns the request's session if it is authentic, unexpired, and not revoked.
func (o *OIDCAuthenticator) readSession(r *http.Request) (*oidcSessionPayload, bool) {
	c, err := r.Cookie(o.sessionCookie)
	if err != nil {
		return nil, false
	}
	var sess oidcSessionPayload
	if err := openJSON(o.client.aead, c.Value, o.sessionAAD, &sess); err != nil {
		return nil, false
	}
	if strings.TrimSpace(sess.Subject) == "" || sess.IssuedAt.IsZero() ||
		!time.Now().Before(sess.IssuedAt.Add(o.sessionTTL)) ||
		!o.client.revoker.Active(sess.sessionMeta) {
		return nil, false
	}
	return &sess, true
}

func (o *OIDCAuthenticator) checkClaims(sess *oidcSessionPayload) error {
	if !o.cfg.HasAllowlist() {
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
