package auth

import (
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

	"github.com/kclejeune/alcatraz/api/v1alpha1"
	"github.com/kclejeune/alcatraz/internal/secrets"
)

const (
	oidcSessionCookie    = "alcatraz_oidc_session"
	oidcStateCookie      = "alcatraz_oidc_state"
	defaultOIDCSessionTT = 8 * time.Hour
)

var (
	aadOIDCState   = []byte("alcatraz-oidc-state-v1")
	aadOIDCSession = []byte("alcatraz-oidc-session-v1")
)

type oidcDiscovery struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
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
// session cookie and claim allowlists.
type OIDCAuthenticator struct {
	cfg          *v1alpha1.OIDCAuthConfig
	callbackPath string
	clientSecret string
	aead         cipher.AEAD
	httpClient   *http.Client
	sessionTTL   time.Duration

	mu       sync.Mutex
	disc     *oidcDiscovery
	verifier *jwtAuth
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
		httpClient = &http.Client{Timeout: 10 * time.Second}
	}
	ttl := cfg.SessionTTL.Duration
	if ttl <= 0 {
		ttl = defaultOIDCSessionTT
	}
	return &OIDCAuthenticator{
		cfg:          cfg,
		callbackPath: parsedRedirect.Path,
		clientSecret: strings.TrimSpace(string(clientSecretBytes)),
		aead:         aead,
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
			next.ServeHTTP(w, r)
			return
		}
		o.startLogin(w, r)
	})
}

func (o *OIDCAuthenticator) discover(ctx context.Context) (*oidcDiscovery, *jwtAuth, error) {
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.disc != nil && o.verifier != nil {
		return o.disc, o.verifier, nil
	}
	wellKnown := strings.TrimRight(o.cfg.Issuer, "/") + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, wellKnown, nil)
	if err != nil {
		return nil, nil, err
	}
	resp, err := o.httpClient.Do(req)
	if err != nil {
		return nil, nil, fmt.Errorf("oidc discovery: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("oidc discovery status %d", resp.StatusCode)
	}
	var disc oidcDiscovery
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&disc); err != nil {
		return nil, nil, fmt.Errorf("decode oidc discovery: %w", err)
	}
	if strings.TrimRight(disc.Issuer, "/") != strings.TrimRight(o.cfg.Issuer, "/") {
		return nil, nil, fmt.Errorf(
			"oidc discovery issuer %q does not match %q",
			disc.Issuer,
			o.cfg.Issuer,
		)
	}
	for _, ep := range []string{disc.AuthorizationEndpoint, disc.TokenEndpoint, disc.JWKSURI} {
		if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(ep)), "https://") {
			return nil, nil, fmt.Errorf("oidc discovery endpoint %q must use https://", ep)
		}
	}
	verifier, err := newJWTAuth(&v1alpha1.JWTAuthConfig{
		Issuer:    o.cfg.Issuer,
		Audiences: []string{o.cfg.ClientID},
		JWKS:      v1alpha1.JWKSConfig{URL: disc.JWKSURI},
	}, nil)
	if err != nil {
		return nil, nil, fmt.Errorf("init oidc jwks verifier: %w", err)
	}
	verifier.httpCli = o.httpClient
	o.disc = &disc
	o.verifier = verifier
	return o.disc, o.verifier, nil
}

func (o *OIDCAuthenticator) startLogin(w http.ResponseWriter, r *http.Request) {
	disc, _, err := o.discover(r.Context())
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
	verifier, err := randomToken(32)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	returnTo := sanitizeReturnTo(r.URL.RequestURI())
	sealed, err := o.seal(oidcStatePayload{
		State:        state,
		Nonce:        nonce,
		CodeVerifier: verifier,
		ReturnTo:     returnTo,
		ExpiresAt:    time.Now().UTC().Add(10 * time.Minute),
	}, aadOIDCState)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}

	http.SetCookie(w, &http.Cookie{
		Name:     oidcStateCookie,
		Value:    sealed,
		Path:     "/",
		HttpOnly: true,
		Secure:   r.TLS != nil,
		SameSite: http.SameSiteLaxMode,
		MaxAge:   600,
	})

	scopes := o.cfg.Scopes
	if len(scopes) == 0 {
		scopes = []string{"openid", "profile", "email"}
	}
	u, err := url.Parse(disc.AuthorizationEndpoint)
	if err != nil {
		http.Error(w, "invalid authorization endpoint", http.StatusBadGateway)
		return
	}
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", o.cfg.ClientID)
	q.Set("redirect_uri", o.cfg.RedirectURL)
	q.Set("scope", strings.Join(scopes, " "))
	q.Set("state", state)
	q.Set("nonce", nonce)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	u.RawQuery = q.Encode()

	http.Redirect(w, r, u.String(), http.StatusFound)
}

func (o *OIDCAuthenticator) handleCallback(w http.ResponseWriter, r *http.Request) {
	disc, verifier, err := o.discover(r.Context())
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
		aadOIDCState,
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

	form := url.Values{
		"grant_type":    {"authorization_code"},
		"code":          {code},
		"redirect_uri":  {o.cfg.RedirectURL},
		"client_id":     {o.cfg.ClientID},
		"client_secret": {o.clientSecret},
		"code_verifier": {st.CodeVerifier},
	}
	tokenReq, err := http.NewRequestWithContext(
		r.Context(),
		http.MethodPost,
		disc.TokenEndpoint,
		strings.NewReader(form.Encode()),
	)
	if err != nil {
		http.Error(w, "token request error", http.StatusInternalServerError)
		return
	}
	tokenReq.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	tokenResp, err := o.httpClient.Do(tokenReq)
	if err != nil {
		http.Error(w, "token exchange failed", http.StatusBadGateway)
		return
	}
	defer func() { _ = tokenResp.Body.Close() }()
	if tokenResp.StatusCode != http.StatusOK {
		http.Error(w, "token exchange rejected", http.StatusUnauthorized)
		return
	}
	var tok struct {
		IDToken string `json:"id_token"`
	}
	if err := json.NewDecoder(io.LimitReader(tokenResp.Body, 1<<20)).
		Decode(&tok); err != nil ||
		tok.IDToken == "" {
		http.Error(w, "missing id_token", http.StatusUnauthorized)
		return
	}

	authReq := r.Clone(r.Context())
	authReq.Header = make(http.Header)
	authReq.Header.Set("Authorization", "Bearer "+tok.IDToken)
	sub, _, err := verifier.Authenticate(authReq)
	if err != nil || sub == "" {
		http.Error(w, "invalid id_token", http.StatusUnauthorized)
		return
	}
	claims := extractOIDCClaims(tok.IDToken)
	if st.Nonce == "" || subtle.ConstantTimeCompare([]byte(claims.Nonce), []byte(st.Nonce)) != 1 {
		http.Error(w, "invalid id_token nonce", http.StatusUnauthorized)
		return
	}
	sess := oidcSessionPayload{
		Subject:       sub,
		Email:         claims.Email,
		EmailVerified: claims.EmailVerified,
		Groups:        claims.Groups,
		ExpiresAt:     time.Now().UTC().Add(o.sessionTTL),
	}
	if err := o.checkClaims(&sess); err != nil {
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	sealed, err := o.seal(sess, aadOIDCSession)
	if err != nil {
		http.Error(w, "internal error", http.StatusInternalServerError)
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name:     oidcStateCookie,
		Value:    "",
		Path:     "/",
		HttpOnly: true,
		Secure:   r.TLS != nil,
		MaxAge:   -1,
	})
	http.SetCookie(w, &http.Cookie{
		Name:     oidcSessionCookie,
		Value:    sealed,
		Path:     "/",
		HttpOnly: true,
		Secure:   r.TLS != nil,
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
	if err := o.open(c.Value, aadOIDCSession, &sess); err != nil {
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

type oidcTokenClaims struct {
	Email         string   `json:"email"`
	EmailVerified bool     `json:"email_verified"`
	Nonce         string   `json:"nonce"`
	Groups        []string `json:"groups"`
}

func extractOIDCClaims(idToken string) oidcTokenClaims {
	parts := strings.Split(idToken, ".")
	if len(parts) != 3 {
		return oidcTokenClaims{}
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return oidcTokenClaims{}
	}
	var claims oidcTokenClaims
	_ = json.Unmarshal(payload, &claims)
	return claims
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
