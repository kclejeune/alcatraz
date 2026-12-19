package auth

import (
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/kclejeune/alcatraz/api/v1alpha1"
	"github.com/kclejeune/alcatraz/internal/secrets"
	"github.com/kclejeune/alcatraz/internal/source"
	"github.com/kclejeune/alcatraz/internal/tlsutil"
)

// ErrUnauthorized indicates that an inbound request failed authentication.
var ErrUnauthorized = errors.New("unauthorized")

// InboundAuthenticator verifies consumer-to-cell requests and returns the authenticated
// identity string along with any inbound auth/identity headers that must be stripped.
type InboundAuthenticator interface {
	Authenticate(r *http.Request) (identity string, stripHeaders []string, err error)
	MTLSVerifier() *tlsutil.MTLSVerifier
}

// PrincipalAuthenticator is an optional extension of InboundAuthenticator that returns both the
// verified user identity and any associated groups (supported by basic, trustedHeader, and jwt).
type PrincipalAuthenticator interface {
	AuthenticatePrincipal(r *http.Request) (Principal, []string, error)
}

// BasicRealmProvider is optionally implemented by HTTP Basic authenticators to emit a
// WWW-Authenticate challenge header on 401 responses.
type BasicRealmProvider interface {
	BasicRealm() string
}

// NewInbound constructs an InboundAuthenticator for the given InboundAuthSpec.
func NewInbound(
	spec v1alpha1.InboundAuthSpec,
	resolver secrets.Resolver,
) (InboundAuthenticator, error) {
	switch spec.Mode {
	case v1alpha1.InboundAuthNone:
		return &noneAuth{}, nil
	case v1alpha1.InboundAuthToken:
		return newTokenAuth(spec.Token, resolver)
	case v1alpha1.InboundAuthTrustedHeader:
		return newTrustedHeaderAuth(spec.TrustedHeader, resolver)
	case v1alpha1.InboundAuthJWT:
		if spec.JWT == nil {
			return nil, errors.New("jwt config is required")
		}
		return newJWTAuth(spec.JWT, resolver)
	case v1alpha1.InboundAuthMTLS:
		v, err := tlsutil.NewMTLSVerifier(resolver, spec.MTLS)
		if err != nil {
			return nil, err
		}
		return &mtlsAuth{verifier: v}, nil
	case v1alpha1.InboundAuthBasic:
		return newBasicAuth(spec.Basic, resolver)
	case v1alpha1.InboundAuthOverlayIdentity:
		// Enforced at the listener layer by WrapOverlayListener on overlay-listener cells.
		return &noneAuth{}, nil
	default:
		return nil, fmt.Errorf("unsupported inbound auth mode %q", spec.Mode)
	}
}

type noneAuth struct{}

func (*noneAuth) Authenticate(_ *http.Request) (string, []string, error) { return "", nil, nil }
func (*noneAuth) MTLSVerifier() *tlsutil.MTLSVerifier                    { return nil }

type namedSecret struct {
	name  string
	value []byte
}

type tokenAuth struct {
	header string
	tokens []namedSecret
}

func newTokenAuth(cfg *v1alpha1.TokenAuthConfig, resolver secrets.Resolver) (*tokenAuth, error) {
	if cfg == nil || len(cfg.Tokens) == 0 {
		return nil, errors.New("tokens are required")
	}
	header := cfg.Header
	if header == "" {
		header = "X-Alcatraz-Token"
	}
	tokens := make([]namedSecret, 0, len(cfg.Tokens))
	for _, t := range cfg.Tokens {
		val, err := resolver.Resolve(t.SecretRef)
		if err != nil {
			return nil, fmt.Errorf("resolve token %q: %w", t.Name, err)
		}
		tokens = append(tokens, namedSecret{name: t.Name, value: val})
	}
	return &tokenAuth{header: header, tokens: tokens}, nil
}

func (a *tokenAuth) Authenticate(r *http.Request) (string, []string, error) {
	provided := []byte(strings.TrimSpace(r.Header.Get(a.header)))
	if len(provided) == 0 {
		return "", []string{a.header}, ErrUnauthorized
	}
	var matched string
	for _, tok := range a.tokens {
		if subtle.ConstantTimeCompare(provided, tok.value) == 1 {
			matched = tok.name
		}
	}
	if matched == "" {
		return "", []string{a.header}, ErrUnauthorized
	}
	return "token:" + matched, []string{a.header}, nil
}

func (a *tokenAuth) MTLSVerifier() *tlsutil.MTLSVerifier { return nil }

type trustedHeaderAuth struct {
	userHeader    string
	groupsHeader  string
	mtlsVerifier  *tlsutil.MTLSVerifier
	fromCIDRs     *source.Allowlist
	allowedUsers  map[string]struct{}
	allowedGroups map[string]struct{}
}

func newTrustedHeaderAuth(
	cfg *v1alpha1.TrustedHeaderAuthConfig,
	resolver secrets.Resolver,
) (*trustedHeaderAuth, error) {
	if cfg == nil || cfg.From == nil || (cfg.From.MTLS == nil && len(cfg.From.CIDRs) == 0) ||
		strings.TrimSpace(cfg.UserHeader) == "" {
		return nil, errors.New("trustedHeader requires userHeader and a trusted proxy")
	}
	a := &trustedHeaderAuth{
		userHeader:    cfg.UserHeader,
		groupsHeader:  cfg.GroupsHeader,
		allowedUsers:  toSet(cfg.AllowedUsers, normalizeUser),
		allowedGroups: toSet(cfg.AllowedGroups, strings.TrimSpace),
	}
	if cfg.From.MTLS != nil {
		v, err := tlsutil.NewMTLSVerifier(resolver, cfg.From.MTLS)
		if err != nil {
			return nil, fmt.Errorf("trustedHeader from.mtls: %w", err)
		}
		a.mtlsVerifier = v
	}
	if len(cfg.From.CIDRs) > 0 {
		allow, err := source.ParseAllowlist(cfg.From.CIDRs)
		if err != nil {
			return nil, fmt.Errorf("trustedHeader from.cidrs: %w", err)
		}
		a.fromCIDRs = allow
	}
	return a, nil
}

func (a *trustedHeaderAuth) Authenticate(r *http.Request) (string, []string, error) {
	p, strip, err := a.AuthenticatePrincipal(r)
	if err != nil {
		return "", strip, err
	}
	return "user:" + p.User, strip, nil
}

func (a *trustedHeaderAuth) AuthenticatePrincipal(r *http.Request) (Principal, []string, error) {
	strip := []string{a.userHeader}
	if a.groupsHeader != "" {
		strip = append(strip, a.groupsHeader)
	}

	if a.mtlsVerifier != nil {
		if _, err := a.mtlsVerifier.VerifyState(r.TLS); err != nil {
			return Principal{}, strip, fmt.Errorf(
				"%w: proxy mTLS check failed: %v",
				ErrUnauthorized,
				err,
			)
		}
	}
	if a.fromCIDRs != nil {
		// When PROXY protocol v2 is enabled, r.RemoteAddr holds the asserted client address
		// rather than the transport proxy peer. Check the actual transport proxy IP from context
		// when present so a client-asserted IP cannot satisfy or spoof trustedHeader.from.cidrs.
		peerIP, ok := source.ProxyIPFromContext(r.Context())
		peerLabel := r.RemoteAddr
		if ok {
			peerLabel = peerIP.String()
		} else {
			peerIP, ok = source.AddrStringIP(r.RemoteAddr)
		}
		if !ok || !a.fromCIDRs.Contains(peerIP) {
			return Principal{}, strip, fmt.Errorf(
				"%w: peer %s not in trustedHeader.from.cidrs",
				ErrUnauthorized,
				peerLabel,
			)
		}
	}

	user := strings.TrimSpace(r.Header.Get(a.userHeader))
	if user == "" {
		return Principal{}, strip, fmt.Errorf(
			"%w: missing %s header",
			ErrUnauthorized,
			a.userHeader,
		)
	}
	var groups []string
	if a.groupsHeader != "" {
		groups = ParseGroupsHeader(r.Header.Get(a.groupsHeader))
	}
	if !matchesAllowlist(normalizeUser(user), groups, a.allowedUsers, a.allowedGroups) {
		return Principal{}, strip, fmt.Errorf("%w: user/group not in allowlist", ErrUnauthorized)
	}
	return Principal{User: user, Groups: groups}, strip, nil
}

// normalizeUser canonicalizes a case-insensitive user name for allowlist lookups.
func normalizeUser(s string) string { return strings.ToLower(strings.TrimSpace(s)) }

// toSet builds a lookup set from items after applying normalize, dropping blank results. It
// returns nil for an empty input.
func toSet(items []string, normalize func(string) string) map[string]struct{} {
	if len(items) == 0 {
		return nil
	}
	m := make(map[string]struct{}, len(items))
	for _, s := range items {
		if v := normalize(s); v != "" {
			m[v] = struct{}{}
		}
	}
	return m
}

// matchesAllowlist reports whether userKey (already normalized by the caller) or any trimmed
// group is allowed. Empty allowlists permit everyone.
func matchesAllowlist(
	userKey string,
	groups []string,
	allowedUsers, allowedGroups map[string]struct{},
) bool {
	if len(allowedUsers) == 0 && len(allowedGroups) == 0 {
		return true
	}
	if _, ok := allowedUsers[userKey]; ok {
		return true
	}
	for _, g := range groups {
		if _, ok := allowedGroups[strings.TrimSpace(g)]; ok {
			return true
		}
	}
	return false
}

func (a *trustedHeaderAuth) MTLSVerifier() *tlsutil.MTLSVerifier { return a.mtlsVerifier }

type mtlsAuth struct {
	verifier *tlsutil.MTLSVerifier
}

func (a *mtlsAuth) Authenticate(r *http.Request) (string, []string, error) {
	id, err := a.verifier.VerifyState(r.TLS)
	if err != nil {
		return "", nil, fmt.Errorf("%w: %v", ErrUnauthorized, err)
	}
	return id, nil, nil
}

func (a *mtlsAuth) MTLSVerifier() *tlsutil.MTLSVerifier { return a.verifier }
