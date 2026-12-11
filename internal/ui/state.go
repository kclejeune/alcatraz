package ui

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"

	"github.com/kclejeune/alcatraz/api/v1alpha1"
)

// State holds UI-managed overrides stored separately from declarative Cell YAML.
type State struct {
	RouteToggles  map[string]bool      `json:"routeToggles,omitempty"`
	DynamicRoutes []v1alpha1.RouteSpec `json:"dynamicRoutes,omitempty"`
}

// ErrRouteExists is returned when attempting to create a dynamic route that already exists.
var ErrRouteExists = errors.New("dynamic route already exists")

// ErrRouteNotFound is returned when attempting to update a dynamic route that does not exist.
var ErrRouteNotFound = errors.New("dynamic route not found")

// ValidateDynamicRoutePolicy ensures UI-created or persisted dynamic routes cannot reference
// cell-mounted secrets or assert forwarded identities (preventing delegated route editors from
// exfiltrating cell credentials or forging upstream identities).
func ValidateDynamicRoutePolicy(r v1alpha1.RouteSpec) error {
	if r.Auth.Upstream != nil {
		if r.Auth.Upstream.InjectHeader != nil {
			return errors.New(
				"dynamic routes cannot use auth.upstream.injectHeader secret bindings",
			)
		}
		if r.Auth.Upstream.MTLS != nil {
			return errors.New("dynamic routes cannot use auth.upstream.mtls secret bindings")
		}
		if r.Auth.Upstream.ForwardIdentity {
			return errors.New("dynamic routes cannot enable auth.upstream.forwardIdentity")
		}
	}
	if r.Auth.Inbound.Token != nil {
		return errors.New("dynamic routes cannot configure token secret bindings")
	}
	if r.Auth.Inbound.JWT != nil {
		return errors.New(
			"dynamic routes cannot configure JWT auth (remote JWKS or secret bindings)",
		)
	}
	if r.Auth.Inbound.TrustedHeader != nil && r.Auth.Inbound.TrustedHeader.From != nil &&
		r.Auth.Inbound.TrustedHeader.From.MTLS != nil {
		return errors.New("dynamic routes cannot configure trustedHeader mTLS CA secret bindings")
	}
	if r.Auth.Inbound.OIDC != nil {
		return errors.New("dynamic routes cannot configure OIDC secret bindings")
	}
	if r.Auth.Inbound.Password != nil {
		return errors.New("dynamic routes cannot configure password secret bindings")
	}
	if r.Auth.Inbound.Basic != nil {
		return errors.New("dynamic routes cannot configure HTTP basic auth secret bindings")
	}
	if r.Sources != nil && r.Sources.CrowdSec != nil {
		return errors.New("dynamic routes cannot configure CrowdSec LAPI bouncers")
	}
	if r.Auth.Inbound.MTLS != nil {
		return errors.New("dynamic routes cannot configure mTLS CA secret bindings")
	}
	if r.Listen.TLS != nil &&
		(r.Listen.TLS.CertRef.Name != "" || r.Listen.TLS.KeyRef.Name != "" ||
			r.Listen.TLS.ACME != nil) {
		return errors.New("dynamic routes cannot reference TLS secrets or ACME configuration")
	}
	if r.Upstream.TLS != nil && r.Upstream.TLS.CARef != nil {
		return errors.New("dynamic routes cannot reference upstream TLS CA secrets")
	}
	if r.Upstream.HealthCheck != nil && r.Upstream.HealthCheck.Enabled {
		return errors.New("dynamic routes cannot configure upstream health checks")
	}
	return nil
}

// ValidateAllowedUpstream verifies that host matches at least one entry in allowedUpstreams
// (exact hostname, path.Match glob pattern, or IP/CIDR prefix) when the allowlist is non-empty.
func ValidateAllowedUpstream(host string, allowedUpstreams []string) error {
	if len(allowedUpstreams) == 0 {
		return nil
	}
	normHost := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	ip, parseErr := netip.ParseAddr(normHost)
	isIP := parseErr == nil
	if isIP {
		ip = ip.Unmap()
	}
	for _, entry := range allowedUpstreams {
		pat := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(entry), "."))
		if pat == "" {
			continue
		}
		if isIP {
			if pfx, err := netip.ParsePrefix(pat); err == nil {
				if pfx.Addr().Is4In6() && pfx.Bits() >= 96 {
					pfx = netip.PrefixFrom(pfx.Addr().Unmap(), pfx.Bits()-96)
				}
				if pfx.Contains(ip) {
					return nil
				}
				continue
			}
			if a, err := netip.ParseAddr(pat); err == nil && a.Unmap() == ip {
				return nil
			}
		}
		if pat == normHost {
			return nil
		}
		if matched, err := path.Match(pat, normHost); err == nil && matched {
			return nil
		}
	}
	return fmt.Errorf("upstream host %q is not permitted by spec.ui.allowedUpstreams", host)
}

// Store manages thread-safe access and atomic persistence of UI State.
type Store struct {
	mutateMu sync.Mutex
	mu       sync.RWMutex
	path     string
	state    State
	onApply  func(State) error
}

// SetOnApply registers a callback invoked before committing any mutation. If it returns an error,
// the mutation is aborted and not persisted.
func (s *Store) SetOnApply(fn func(State) error) {
	s.mu.Lock()
	s.onApply = fn
	s.mu.Unlock()
}

func (s *Store) applyCandidate(cand State) error {
	s.mu.RLock()
	fn := s.onApply
	s.mu.RUnlock()
	if fn != nil {
		return fn(cand)
	}
	return nil
}

// NewStore loads existing UI state from stateDir/ui-state.json (or initializes an empty in-memory
// store if stateDir is empty).
func NewStore(stateDir string) (*Store, error) {
	s := &Store{
		state: State{RouteToggles: make(map[string]bool)},
	}
	if stateDir == "" {
		return s, nil
	}
	s.path = filepath.Join(stateDir, "ui-state.json")
	raw, err := os.ReadFile(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return s, nil
		}
		return nil, fmt.Errorf("read ui state: %w", err)
	}
	if err := json.Unmarshal(raw, &s.state); err != nil {
		return nil, fmt.Errorf("parse ui state: %w", err)
	}
	if s.state.RouteToggles == nil {
		s.state.RouteToggles = make(map[string]bool)
	}
	for _, dyn := range s.state.DynamicRoutes {
		if err := ValidateDynamicRoutePolicy(dyn); err != nil {
			return nil, fmt.Errorf("saved dynamic route %q rejected: %w", dyn.Name, err)
		}
	}
	return s, nil
}

// Snapshot returns a copy of the current UI state.
func (s *Store) Snapshot() State {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cloneLocked()
}

// ToggleRoute flips the enabled state of routeName, reconciles it live, and persists atomically.
func (s *Store) ToggleRoute(routeName string, defaultEnabled bool) (bool, error) {
	return s.ToggleRouteValidated(routeName, func(State) (bool, error) {
		return defaultEnabled, nil
	})
}

// ToggleRouteValidated authorizes/resolves defaultEnabled under the mutation lock, flips the
// enabled state of routeName, reconciles it live, and persists atomically.
func (s *Store) ToggleRouteValidated(
	routeName string,
	prepare func(snap State) (defaultEnabled bool, err error),
) (bool, error) {
	s.mutateMu.Lock()
	defer s.mutateMu.Unlock()

	s.mu.RLock()
	prev := s.cloneLocked()
	s.mu.RUnlock()

	defaultEnabled, err := prepare(prev)
	if err != nil {
		return false, err
	}
	cur := defaultEnabled
	if v, ok := prev.RouteToggles[routeName]; ok {
		cur = v
	}

	next := !cur
	cand := cloneState(prev)
	cand.RouteToggles[routeName] = next
	if err := s.applyCandidate(cand); err != nil {
		return cur, err
	}
	if err := s.saveCandidateLocked(cand); err != nil {
		_ = s.applyCandidate(prev)
		return cur, err
	}
	s.mu.Lock()
	s.state = cand
	s.mu.Unlock()
	return next, nil
}

// UpsertDynamicRoute adds a UI-managed route atomically.
func (s *Store) UpsertDynamicRoute(r v1alpha1.RouteSpec) error {
	return s.UpsertDynamicRouteValidated(r, nil)
}

// UpsertDynamicRouteValidated validates, reconciles, and persists a UI-managed route atomically.
func (s *Store) UpsertDynamicRouteValidated(
	r v1alpha1.RouteSpec,
	validate func(existing []v1alpha1.RouteSpec) error,
) error {
	if err := ValidateDynamicRoutePolicy(r); err != nil {
		return err
	}
	s.mutateMu.Lock()
	defer s.mutateMu.Unlock()

	s.mu.RLock()
	prev := s.cloneLocked()
	s.mu.RUnlock()

	cand := cloneState(prev)
	for i := range cand.DynamicRoutes {
		if cand.DynamicRoutes[i].Name == r.Name {
			return ErrRouteExists
		}
	}
	if validate != nil {
		if err := validate(cand.DynamicRoutes); err != nil {
			return err
		}
	}
	cand.DynamicRoutes = append(cand.DynamicRoutes, r)
	if err := s.applyCandidate(cand); err != nil {
		return err
	}
	if err := s.saveCandidateLocked(cand); err != nil {
		_ = s.applyCandidate(prev)
		return err
	}
	s.mu.Lock()
	s.state = cand
	s.mu.Unlock()
	return nil
}

// ReplaceDynamicRouteValidated authorizes under the mutation lock BEFORE checking existence,
// merges/replaces an existing UI-managed route via mutate, reconciles live, and persists
// atomically.
func (s *Store) ReplaceDynamicRouteValidated(
	name string,
	authorize func() error,
	mutate func(current v1alpha1.RouteSpec, otherExisting []v1alpha1.RouteSpec) (v1alpha1.RouteSpec, error),
) error {
	s.mutateMu.Lock()
	defer s.mutateMu.Unlock()

	if authorize != nil {
		if err := authorize(); err != nil {
			return err
		}
	}

	s.mu.RLock()
	prev := s.cloneLocked()
	s.mu.RUnlock()

	cand := cloneState(prev)
	idx := -1
	others := make([]v1alpha1.RouteSpec, 0, len(cand.DynamicRoutes))
	for i := range cand.DynamicRoutes {
		if cand.DynamicRoutes[i].Name == name {
			idx = i
			continue
		}
		others = append(others, cand.DynamicRoutes[i])
	}
	if idx < 0 {
		return ErrRouteNotFound
	}
	updated, err := mutate(cand.DynamicRoutes[idx], others)
	if err != nil {
		return err
	}
	if err := ValidateDynamicRoutePolicy(updated); err != nil {
		return err
	}
	cand.DynamicRoutes[idx] = updated
	if err := s.applyCandidate(cand); err != nil {
		return err
	}
	if err := s.saveCandidateLocked(cand); err != nil {
		_ = s.applyCandidate(prev)
		return err
	}
	s.mu.Lock()
	s.state = cand
	s.mu.Unlock()
	return nil
}

// DeleteDynamicRoute removes a UI-managed route by name atomically. Returns false if not found.
func (s *Store) DeleteDynamicRoute(name string) (bool, error) {
	return s.DeleteDynamicRouteValidated(name, nil)
}

// DeleteDynamicRouteValidated checks authorize under the mutation lock, then removes a UI-managed
// route by name atomically. Returns false if not found.
func (s *Store) DeleteDynamicRouteValidated(
	name string,
	authorize func() error,
) (bool, error) {
	s.mutateMu.Lock()
	defer s.mutateMu.Unlock()

	if authorize != nil {
		if err := authorize(); err != nil {
			return false, err
		}
	}

	s.mu.RLock()
	prev := s.cloneLocked()
	s.mu.RUnlock()

	cand := cloneState(prev)
	for i := range cand.DynamicRoutes {
		if cand.DynamicRoutes[i].Name == name {
			cand.DynamicRoutes = append(cand.DynamicRoutes[:i], cand.DynamicRoutes[i+1:]...)
			delete(cand.RouteToggles, name)
			if err := s.applyCandidate(cand); err != nil {
				return false, err
			}
			if err := s.saveCandidateLocked(cand); err != nil {
				_ = s.applyCandidate(prev)
				return false, err
			}
			s.mu.Lock()
			s.state = cand
			s.mu.Unlock()
			return true, nil
		}
	}
	return false, nil
}

// WithMutationLock serializes external reconcilers (such as SIGHUP hot-reload) with UI route
// mutations so a reload never restores a concurrently deleted or disabled route.
func (s *Store) WithMutationLock(fn func(snap State) error) error {
	s.mutateMu.Lock()
	defer s.mutateMu.Unlock()
	s.mu.RLock()
	snap := s.cloneLocked()
	s.mu.RUnlock()
	return fn(snap)
}

func (s *Store) cloneLocked() State {
	return cloneState(s.state)
}

func cloneState(st State) State {
	toggles := make(map[string]bool, len(st.RouteToggles))
	for k, v := range st.RouteToggles {
		toggles[k] = v
	}
	dyn := append([]v1alpha1.RouteSpec(nil), st.DynamicRoutes...)
	return State{RouteToggles: toggles, DynamicRoutes: dyn}
}

func (s *Store) saveCandidateLocked(st State) error {
	if s.path == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(s.path), 0o700); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, raw, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, s.path)
}
