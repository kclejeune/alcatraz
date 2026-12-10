package auth

import (
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/kclejeune/alcatraz/api/v1alpha1"
	"github.com/kclejeune/alcatraz/internal/secrets"
	"github.com/kclejeune/alcatraz/internal/tlsutil"
)

type basicUserEntry struct {
	username     string
	usernameHash [32]byte
	passwordHash [32]byte
	groups       []string
}

type basicAuth struct {
	realm string
	users []basicUserEntry
}

func newBasicAuth(cfg *v1alpha1.BasicAuthConfig, resolver secrets.Resolver) (*basicAuth, error) {
	if cfg == nil || len(cfg.Users) == 0 {
		return nil, errors.New("basic auth requires at least one user")
	}
	realm := strings.TrimSpace(cfg.Realm)
	if realm == "" {
		realm = "Alcatraz"
	}
	// Strip quotes/newlines so the WWW-Authenticate header cannot be injected.
	realm = strings.NewReplacer("\"", "", "\r", "", "\n", "").Replace(realm)

	entries := make([]basicUserEntry, 0, len(cfg.Users))
	for _, u := range cfg.Users {
		uname := strings.TrimSpace(u.Username)
		if uname == "" {
			return nil, errors.New("basic auth username must be non-empty")
		}
		rawPwd, err := resolver.Resolve(u.PasswordRef)
		if err != nil {
			return nil, fmt.Errorf("resolve basic auth password for %q: %w", uname, err)
		}
		pwd := strings.TrimSpace(string(rawPwd))
		if pwd == "" {
			return nil, fmt.Errorf("basic auth password for %q must be non-empty", uname)
		}
		entries = append(entries, basicUserEntry{
			username:     uname,
			usernameHash: sha256.Sum256([]byte(uname)),
			passwordHash: sha256.Sum256([]byte(pwd)),
			groups:       append([]string(nil), u.Groups...),
		})
	}
	return &basicAuth{
		realm: realm,
		users: entries,
	}, nil
}

func (a *basicAuth) Authenticate(r *http.Request) (string, []string, error) {
	p, strip, err := a.AuthenticatePrincipal(r)
	if err != nil {
		return "", strip, err
	}
	return "basic:" + p.User, strip, nil
}

func (a *basicAuth) AuthenticatePrincipal(r *http.Request) (Principal, []string, error) {
	strip := []string{"Authorization"}
	user, pass, ok := r.BasicAuth()
	if !ok || user == "" {
		return Principal{}, strip, ErrUnauthorized
	}
	uHash := sha256.Sum256([]byte(user))
	pHash := sha256.Sum256([]byte(pass))

	matchedIdx := -1
	for i := range a.users {
		uOK := subtle.ConstantTimeCompare(uHash[:], a.users[i].usernameHash[:]) == 1
		pOK := subtle.ConstantTimeCompare(pHash[:], a.users[i].passwordHash[:]) == 1
		if uOK && pOK {
			matchedIdx = i
		}
	}
	if matchedIdx < 0 {
		return Principal{}, strip, ErrUnauthorized
	}
	entry := a.users[matchedIdx]
	return Principal{
		User:   entry.username,
		Groups: append([]string(nil), entry.groups...),
	}, strip, nil
}

func (a *basicAuth) BasicRealm() string                  { return a.realm }
func (a *basicAuth) MTLSVerifier() *tlsutil.MTLSVerifier { return nil }
