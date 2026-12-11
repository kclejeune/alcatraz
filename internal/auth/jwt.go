package auth

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/kclejeune/alcatraz/api/v1alpha1"
	"github.com/kclejeune/alcatraz/internal/secrets"
	"github.com/kclejeune/alcatraz/internal/tlsutil"
)

const (
	jwksCacheTTL       = 15 * time.Minute
	jwksMinRefreshWait = 30 * time.Second
)

type jwkSet struct {
	Keys []jwk `json:"keys"`
}

type jwk struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Alg string `json:"alg"`
	Use string `json:"use"`
	// RSA
	N string `json:"n"`
	E string `json:"e"`
	// EC
	Crv string `json:"crv"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

type jwtHeader struct {
	Alg string `json:"alg"`
	Kid string `json:"kid"`
}

type jwtClaims struct {
	Iss string   `json:"iss"`
	Sub string   `json:"sub"`
	Aud audience `json:"aud"`
	Exp int64    `json:"exp"`
	Nbf int64    `json:"nbf"`
}

type audience []string

func (a *audience) UnmarshalJSON(b []byte) error {
	var single string
	if err := json.Unmarshal(b, &single); err == nil {
		*a = []string{single}
		return nil
	}
	var list []string
	if err := json.Unmarshal(b, &list); err != nil {
		return err
	}
	*a = list
	return nil
}

type jwkEntry struct {
	pub crypto.PublicKey
	alg string
}

type jwtAuth struct {
	header        string
	issuer        string
	audiences     []string
	jwksURL       string
	groupsClaim   string
	allowedUsers  map[string]struct{}
	allowedGroups map[string]struct{}
	httpCli       *http.Client

	refreshMu   sync.Mutex
	mu          sync.RWMutex
	keys        map[string]jwkEntry
	fallback    []jwkEntry
	fetchedAt   time.Time
	lastRefresh time.Time
}

func newJWTAuth(cfg *v1alpha1.JWTAuthConfig, resolver secrets.Resolver) (*jwtAuth, error) {
	header := cfg.Header
	if header == "" {
		header = "Authorization"
	}
	groupsClaim := strings.TrimSpace(cfg.GroupsClaim)
	if groupsClaim == "" {
		groupsClaim = "groups"
	}
	a := &jwtAuth{
		header:        header,
		issuer:        cfg.Issuer,
		audiences:     cfg.Audiences,
		jwksURL:       cfg.JWKS.URL,
		groupsClaim:   groupsClaim,
		allowedUsers:  toExactSet(cfg.AllowedUsers),
		allowedGroups: toExactSet(cfg.AllowedGroups),
		httpCli: &http.Client{
			Timeout: 5 * time.Second,
			CheckRedirect: func(req *http.Request, via []*http.Request) error {
				if len(via) >= 5 {
					return errors.New("stopped after 5 redirects")
				}
				if !strings.EqualFold(req.URL.Scheme, "https") {
					return errors.New("refusing JWKS redirect to non-https URL")
				}
				return nil
			},
		},
		keys: make(map[string]jwkEntry),
	}

	if cfg.JWKS.SecretRef != nil {
		raw, err := resolver.Resolve(*cfg.JWKS.SecretRef)
		if err != nil {
			return nil, fmt.Errorf("resolve static JWKS %q: %w", cfg.JWKS.SecretRef.Name, err)
		}
		if err := a.loadJWKSBytes(raw); err != nil {
			return nil, fmt.Errorf("parse static JWKS: %w", err)
		}
	}
	return a, nil
}

func (a *jwtAuth) MTLSVerifier() *tlsutil.MTLSVerifier { return nil }

func (a *jwtAuth) Authenticate(r *http.Request) (string, []string, error) {
	p, strip, err := a.AuthenticatePrincipal(r)
	if err != nil {
		return "", strip, err
	}
	return "jwt:" + p.User, strip, nil
}

func (a *jwtAuth) AuthenticatePrincipal(r *http.Request) (Principal, []string, error) {
	strip := []string{a.header}
	raw := strings.TrimSpace(r.Header.Get(a.header))
	if raw == "" {
		return Principal{}, strip, ErrUnauthorized
	}
	if strings.EqualFold(a.header, "Authorization") {
		if strings.HasPrefix(strings.ToLower(raw), "bearer ") {
			raw = strings.TrimSpace(raw[7:])
		} else {
			return Principal{}, strip, ErrUnauthorized
		}
	}

	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return Principal{}, strip, ErrUnauthorized
	}

	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return Principal{}, strip, ErrUnauthorized
	}
	var hdr jwtHeader
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil {
		return Principal{}, strip, ErrUnauthorized
	}

	claimsBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return Principal{}, strip, ErrUnauthorized
	}
	var claims jwtClaims
	if err := json.Unmarshal(claimsBytes, &claims); err != nil {
		return Principal{}, strip, ErrUnauthorized
	}

	sig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return Principal{}, strip, ErrUnauthorized
	}

	signingInput := []byte(parts[0] + "." + parts[1])
	if err := a.verifySignature(hdr.Alg, hdr.Kid, signingInput, sig); err != nil {
		return Principal{}, strip, fmt.Errorf("%w: %v", ErrUnauthorized, err)
	}

	now := time.Now().Unix()
	if claims.Iss != a.issuer {
		return Principal{}, strip, fmt.Errorf("%w: issuer mismatch", ErrUnauthorized)
	}
	if !audienceMatches(claims.Aud, a.audiences) {
		return Principal{}, strip, fmt.Errorf("%w: audience mismatch", ErrUnauthorized)
	}
	if claims.Exp == 0 || now >= claims.Exp {
		return Principal{}, strip, fmt.Errorf("%w: token expired", ErrUnauthorized)
	}
	if claims.Nbf != 0 && now < claims.Nbf {
		return Principal{}, strip, fmt.Errorf("%w: token not yet valid", ErrUnauthorized)
	}

	if strings.TrimSpace(claims.Sub) == "" {
		return Principal{}, strip, fmt.Errorf("%w: empty subject", ErrUnauthorized)
	}
	sub := claims.Sub
	groups := extractJWTGroups(claimsBytes, a.groupsClaim)
	if !matchesExactUserOrGroupAllowlist(sub, groups, a.allowedUsers, a.allowedGroups) {
		return Principal{}, strip, fmt.Errorf(
			"%w: jwt user/group not in allowlist",
			ErrUnauthorized,
		)
	}
	return Principal{User: sub, Groups: groups}, strip, nil
}

func extractJWTGroups(claimsBytes []byte, claimName string) []string {
	var rawMap map[string]any
	if err := json.Unmarshal(claimsBytes, &rawMap); err != nil {
		return nil
	}
	v, ok := rawMap[claimName]
	if !ok || v == nil {
		return nil
	}
	switch typed := v.(type) {
	case string:
		return ParseGroupsHeader(typed)
	case []any:
		out := make([]string, 0, len(typed))
		for _, elem := range typed {
			if s, ok := elem.(string); ok {
				if s = strings.TrimSpace(s); s != "" {
					out = append(out, s)
				}
			}
		}
		return out
	default:
		return nil
	}
}

func (a *jwtAuth) verifySignature(alg, kid string, input, sig []byte) error {
	keys := a.lookupKeys(kid)
	if len(keys) == 0 && a.jwksURL != "" {
		_ = a.refreshRemoteJWKS()
		keys = a.lookupKeys(kid)
	}
	if len(keys) == 0 {
		return errors.New("no matching JWKS key")
	}
	for _, entry := range keys {
		if entry.alg != "" && entry.alg != alg {
			continue
		}
		if verifyJWS(alg, entry.pub, input, sig) == nil {
			return nil
		}
	}
	return errors.New("invalid JWT signature")
}

func (a *jwtAuth) lookupKeys(kid string) []jwkEntry {
	a.mu.RLock()
	stale := a.jwksURL != "" && time.Since(a.fetchedAt) > jwksCacheTTL
	var found []jwkEntry
	if kid != "" {
		if k, ok := a.keys[kid]; ok {
			found = []jwkEntry{k}
		}
	} else {
		found = append(found, a.fallback...)
	}
	a.mu.RUnlock()

	if stale {
		_ = a.refreshRemoteJWKS()
		a.mu.RLock()
		defer a.mu.RUnlock()
		if !a.fetchedAt.IsZero() && time.Since(a.fetchedAt) > time.Hour {
			return nil
		}
		if kid != "" {
			if k, ok := a.keys[kid]; ok {
				return []jwkEntry{k}
			}
			return nil
		}
		return slices.Clone(a.fallback)
	}
	return found
}

func (a *jwtAuth) refreshRemoteJWKS() error {
	a.refreshMu.Lock()
	defer a.refreshMu.Unlock()

	a.mu.Lock()
	if time.Since(a.lastRefresh) < jwksMinRefreshWait {
		a.mu.Unlock()
		return nil
	}
	a.lastRefresh = time.Now()
	a.mu.Unlock()

	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, a.jwksURL, nil)
	if err != nil {
		return err
	}
	resp, err := a.httpCli.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("jwks fetch status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	return a.loadJWKSBytes(body)
}

func (a *jwtAuth) loadJWKSBytes(raw []byte) error {
	var set jwkSet
	if err := json.Unmarshal(raw, &set); err != nil {
		return err
	}
	keys := make(map[string]jwkEntry, len(set.Keys))
	var fallback []jwkEntry
	for _, k := range set.Keys {
		if k.Use != "" && k.Use != "sig" {
			continue
		}
		pub, err := parseJWK(k)
		if err != nil {
			continue
		}
		entry := jwkEntry{pub: pub, alg: k.Alg}
		if k.Kid != "" {
			keys[k.Kid] = entry
		}
		fallback = append(fallback, entry)
	}
	if len(set.Keys) == 0 && a.jwksURL != "" {
		a.mu.Lock()
		a.keys = make(map[string]jwkEntry)
		a.fallback = nil
		a.fetchedAt = time.Now()
		a.mu.Unlock()
		return nil
	}
	if len(fallback) == 0 {
		return errors.New("JWKS contains no supported public keys")
	}
	a.mu.Lock()
	a.keys = keys
	a.fallback = fallback
	a.fetchedAt = time.Now()
	a.mu.Unlock()
	return nil
}

func parseJWK(k jwk) (crypto.PublicKey, error) {
	switch k.Kty {
	case "RSA":
		nBytes, err := base64.RawURLEncoding.DecodeString(k.N)
		if err != nil || len(nBytes) < 256 {
			return nil, errors.New("invalid or undersized RSA modulus")
		}
		eBytes, err := base64.RawURLEncoding.DecodeString(k.E)
		if err != nil || len(eBytes) == 0 || len(eBytes) > 4 {
			return nil, errors.New("invalid RSA exponent")
		}
		e := 0
		for _, b := range eBytes {
			e = e<<8 | int(b)
		}
		if e < 3 {
			return nil, errors.New("invalid RSA exponent")
		}
		return &rsa.PublicKey{N: new(big.Int).SetBytes(nBytes), E: e}, nil
	case "EC":
		var curve elliptic.Curve
		switch k.Crv {
		case "P-256":
			curve = elliptic.P256()
		case "P-384":
			curve = elliptic.P384()
		case "P-521":
			curve = elliptic.P521()
		default:
			return nil, fmt.Errorf("unsupported curve %q", k.Crv)
		}
		xBytes, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil {
			return nil, err
		}
		yBytes, err := base64.RawURLEncoding.DecodeString(k.Y)
		if err != nil {
			return nil, err
		}
		keyBytes := (curve.Params().BitSize + 7) / 8
		if len(xBytes) > keyBytes || len(yBytes) > keyBytes {
			return nil, errors.New("EC key coordinate too large")
		}
		uncompressed := make([]byte, 1+2*keyBytes)
		uncompressed[0] = 0x04
		copy(uncompressed[1+keyBytes-len(xBytes):1+keyBytes], xBytes)
		copy(uncompressed[1+2*keyBytes-len(yBytes):], yBytes)
		return ecdsa.ParseUncompressedPublicKey(curve, uncompressed)
	case "OKP":
		if k.Crv != "Ed25519" {
			return nil, fmt.Errorf("unsupported OKP curve %q", k.Crv)
		}
		xBytes, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil || len(xBytes) != ed25519.PublicKeySize {
			return nil, errors.New("invalid Ed25519 key")
		}
		return ed25519.PublicKey(xBytes), nil
	default:
		return nil, fmt.Errorf("unsupported JWK kty %q", k.Kty)
	}
}

func verifyJWS(alg string, pub crypto.PublicKey, input, sig []byte) error {
	switch alg {
	case "RS256", "RS384", "RS512":
		rsaPub, ok := pub.(*rsa.PublicKey)
		if !ok {
			return errors.New("key type mismatch")
		}
		h := hashForAlg(alg)
		sum := h.New()
		sum.Write(input)
		return rsa.VerifyPKCS1v15(rsaPub, h, sum.Sum(nil), sig)
	case "ES256", "ES384", "ES512":
		ecPub, ok := pub.(*ecdsa.PublicKey)
		if !ok {
			return errors.New("key type mismatch")
		}
		expectedCurve := curveForAlg(alg)
		if ecPub.Curve != expectedCurve {
			return errors.New("EC curve does not match JWT alg")
		}
		h := hashForAlg(alg)
		sum := h.New()
		sum.Write(input)
		keyBytes := (ecPub.Curve.Params().BitSize + 7) / 8
		if len(sig) != 2*keyBytes {
			return errors.New("invalid ECDSA signature length")
		}
		r := new(big.Int).SetBytes(sig[:keyBytes])
		s := new(big.Int).SetBytes(sig[keyBytes:])
		if !ecdsa.Verify(ecPub, sum.Sum(nil), r, s) {
			return errors.New("ECDSA verification failed")
		}
		return nil
	case "EdDSA":
		edPub, ok := pub.(ed25519.PublicKey)
		if !ok {
			return errors.New("key type mismatch")
		}
		if !ed25519.Verify(edPub, input, sig) {
			return errors.New("EdDSA verification failed")
		}
		return nil
	default:
		return fmt.Errorf("unsupported JWT alg %q", alg)
	}
}

func curveForAlg(alg string) elliptic.Curve {
	switch alg {
	case "ES256":
		return elliptic.P256()
	case "ES384":
		return elliptic.P384()
	case "ES512":
		return elliptic.P521()
	default:
		return nil
	}
}

func hashForAlg(alg string) crypto.Hash {
	switch alg {
	case "RS256", "ES256":
		return crypto.SHA256
	case "RS384", "ES384":
		return crypto.SHA384
	case "RS512", "ES512":
		return crypto.SHA512
	default:
		return crypto.SHA256
	}
}

func audienceMatches(tokenAud, allowed []string) bool {
	for _, a := range tokenAud {
		if slices.Contains(allowed, a) {
			return true
		}
	}
	return false
}
