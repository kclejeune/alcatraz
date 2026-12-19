package ui

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"sync/atomic"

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
		o := r.Auth.Inbound.OIDC
		if strings.TrimSpace(o.ClientRef) == "" ||
			strings.TrimSpace(o.Issuer) != "" ||
			strings.TrimSpace(o.ClientID) != "" ||
			strings.TrimSpace(o.ClientSecretRef.Name) != "" ||
			strings.TrimSpace(o.ClientSecretRef.Key) != "" ||
			strings.TrimSpace(o.CookieSecretRef.Name) != "" ||
			strings.TrimSpace(o.CookieSecretRef.Key) != "" {
			return errors.New(
				"dynamic routes can only use OIDC via a pre-configured spec.oidcClients clientRef (inline OIDC secrets and issuer are not permitted)",
			)
		}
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

// validateDynamicAuth runs on writes and every reconciliation, including persisted state.
func validateDynamicAuth(spec *v1alpha1.CellSpec, r v1alpha1.RouteSpec) error {
	ui := spec.UI
	if ui == nil {
		ui = &v1alpha1.UISpec{}
	}
	a := r.Auth.Inbound
	switch a.Mode {
	case v1alpha1.InboundAuthNone:
		if !ui.AllowUnauthenticatedDynamicRoutes &&
			v1alpha1.IsPublicExposure(r.EffectiveSources(spec.Sources), spec.Exposure) {
			return errors.New(
				"unauthenticated dynamic routes on public bindings require spec.ui.allowUnauthenticatedDynamicRoutes: true",
			)
		}
	case v1alpha1.InboundAuthTrustedHeader:
		if ui.DynamicTrustedHeader == nil ||
			!reflect.DeepEqual(ui.DynamicTrustedHeader, a.TrustedHeader) {
			return errors.New("dynamic routes require the operator-approved trustedHeader profile")
		}
	case v1alpha1.InboundAuthOIDC:
		o := a.OIDC
		if o == nil || !slices.Contains(ui.DynamicOIDCClients, o.ClientRef) {
			return errors.New("OIDC client is not approved for dynamic routes")
		}
		c, ok := spec.OIDCClients[o.ClientRef]
		if !ok || c.RedirectURL == "" || (o.RedirectURL != "" && o.RedirectURL != c.RedirectURL) ||
			len(o.Scopes) > 0 ||
			o.SessionTTL.Duration != 0 {
			return errors.New(
				"dynamic OIDC routes must inherit client redirect URL, scopes and session TTL",
			)
		}
		if c.Merge(nil).HasAllowlist() &&
			(!subset(o.AllowedGroups, c.AllowedGroups) || !subset(o.AllowedEmails, c.AllowedEmails) || !subset(o.AllowedDomains, c.AllowedDomains)) {
			return errors.New("dynamic OIDC allowlists must be subsets of client allowlists")
		}
	}
	return nil
}

func subset(values, allowed []string) bool {
	for _, v := range values {
		if !slices.Contains(allowed, v) {
			return false
		}
	}
	return true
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
	degraded atomic.Bool
	mutateMu sync.Mutex
	mu       sync.RWMutex
	path     string
	state    State
	onApply  func(State) error
}

// Degraded reports that rollback left live or persisted state out of sync.
func (s *Store) Degraded() bool { return s.degraded.Load() }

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
	return cloneState(s.state)
}

// ToggleRouteValidated authorizes/resolves defaultEnabled under the mutation lock, flips the
// enabled state of routeName, reconciles it live, and persists atomically.
func (s *Store) ToggleRouteValidated(
	routeName string,
	prepare func(snap State) (defaultEnabled bool, err error),
) (bool, error) {
	s.mutateMu.Lock()
	defer s.mutateMu.Unlock()

	prev := s.Snapshot()
	cur, err := prepare(prev)
	if err != nil {
		return false, err
	}
	defaultValue := cur
	if v, ok := prev.RouteToggles[routeName]; ok {
		cur = v
	}
	cand := cloneState(prev)
	if !cur == defaultValue {
		delete(cand.RouteToggles, routeName)
	} else {
		cand.RouteToggles[routeName] = !cur
	}
	if err := s.commitLocked(prev, cand); err != nil {
		return cur, err
	}
	return !cur, nil
}

// UpsertDynamicRouteValidated validates (under the mutation lock), reconciles, and persists a new
// UI-managed route atomically.
func (s *Store) UpsertDynamicRouteValidated(
	r v1alpha1.RouteSpec,
	validate func(existing []v1alpha1.RouteSpec) error,
) error {
	if err := ValidateDynamicRoutePolicy(r); err != nil {
		return err
	}
	s.mutateMu.Lock()
	defer s.mutateMu.Unlock()

	prev := s.Snapshot()
	if indexRoute(prev.DynamicRoutes, r.Name) >= 0 {
		return ErrRouteExists
	}
	if validate != nil {
		if err := validate(prev.DynamicRoutes); err != nil {
			return err
		}
	}
	cand := cloneState(prev)
	cand.DynamicRoutes = append(cand.DynamicRoutes, r)
	return s.commitLocked(prev, cand)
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
	prev := s.Snapshot()
	idx := indexRoute(prev.DynamicRoutes, name)
	if idx < 0 {
		return ErrRouteNotFound
	}
	cand := cloneState(prev)
	others := slices.Delete(slices.Clone(cand.DynamicRoutes), idx, idx+1)
	updated, err := mutate(cand.DynamicRoutes[idx], others)
	if err != nil {
		return err
	}
	if err := ValidateDynamicRoutePolicy(updated); err != nil {
		return err
	}
	cand.DynamicRoutes[idx] = updated
	return s.commitLocked(prev, cand)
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
	prev := s.Snapshot()
	idx := indexRoute(prev.DynamicRoutes, name)
	if idx < 0 {
		return false, nil
	}
	cand := cloneState(prev)
	cand.DynamicRoutes = slices.Delete(cand.DynamicRoutes, idx, idx+1)
	delete(cand.RouteToggles, name)
	if err := s.commitLocked(prev, cand); err != nil {
		return false, err
	}
	return true, nil
}

// commitLocked reconciles cand live, persists it, and publishes it as the current state. If
// persistence fails, the live reconcile is rolled back to prev. Callers must hold mutateMu.
func (s *Store) commitLocked(prev, cand State) error {
	// Detach the caller's route pointers before publishing even in memory-only mode.
	routes, err := copyRoutes(cand.DynamicRoutes)
	if err != nil {
		return err
	}
	cand.DynamicRoutes = routes
	if err := s.applyCandidate(cand); err != nil {
		return err
	}
	if err := s.saveCandidateLocked(cand); err != nil {
		if rollback := s.applyCandidate(prev); rollback != nil {
			s.degraded.Store(true)
			return errors.Join(err, fmt.Errorf("restore previous state: %w", rollback))
		}
		return err
	}
	s.mu.Lock()
	s.state = cand
	s.degraded.Store(false)
	s.mu.Unlock()
	return nil
}

func indexRoute(routes []v1alpha1.RouteSpec, name string) int {
	return slices.IndexFunc(routes, func(r v1alpha1.RouteSpec) bool { return r.Name == name })
}

func cloneState(st State) State {
	toggles := maps.Clone(st.RouteToggles)
	if toggles == nil {
		toggles = make(map[string]bool)
	}
	routes, err := copyRoutes(st.DynamicRoutes)
	if err != nil {
		panic("stored routes failed JSON round trip: " + err.Error())
	}
	return State{RouteToggles: toggles, DynamicRoutes: routes}
}

// The store accepts only routes that round-trip through its persistence format.
func copyRoutes(routes []v1alpha1.RouteSpec) ([]v1alpha1.RouteSpec, error) {
	if len(routes) == 0 {
		return nil, nil
	}
	data, err := json.Marshal(routes)
	if err != nil {
		return nil, err
	}
	var detached []v1alpha1.RouteSpec
	if err = json.Unmarshal(data, &detached); err != nil {
		return nil, err
	}
	return detached, nil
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
	if err := os.Rename(tmp, s.path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// Merged returns a validated candidate without changing either input.
func (st State) Merged(cfg *v1alpha1.Cell) (*v1alpha1.Cell, error) {
	merged := *cfg
	merged.Spec.Routes = slices.Clone(cfg.Spec.Routes)
	for _, r := range st.DynamicRoutes {
		if err := ValidateDynamicRoutePolicy(r); err != nil {
			return nil, err
		}
		if err := validateDynamicAuth(&cfg.Spec, r); err != nil {
			return nil, err
		}
		if cfg.Spec.UI != nil {
			if err := ValidateAllowedUpstream(
				r.Upstream.Host,
				cfg.Spec.UI.AllowedUpstreams,
			); err != nil {
				return nil, err
			}
		}
		merged.Spec.Routes = append(merged.Spec.Routes, r)
	}
	for i, r := range merged.Spec.Routes {
		if v, ok := st.RouteToggles[r.Name]; ok {
			merged.Spec.Routes[i].Enabled = &v
		}
	}
	return &merged, merged.Validate()
}

// ForManifest removes toggles for routes that no longer exist without
// changing persisted state. Preview and live reconciliation use the same rules.
func (st State) ForManifest(cfg *v1alpha1.Cell) State {
	cand := cloneState(st)
	for k := range cand.RouteToggles {
		if indexRoute(cfg.Spec.Routes, k) < 0 && indexRoute(cand.DynamicRoutes, k) < 0 {
			delete(cand.RouteToggles, k)
		}
	}
	return cand
}

// ReconcileManifest drops orphaned overrides only on a successful manifest transition.
func (s *Store) ReconcileManifest(cfg *v1alpha1.Cell, apply func(State) error) error {
	return s.Transition(cfg, apply, s.applyCandidate, nil)
}

// Transition serializes listener changes, persistence, and final publication.
func (s *Store) Transition(
	cfg *v1alpha1.Cell,
	apply, restore func(State) error,
	publish func(),
) error {
	s.mutateMu.Lock()
	defer s.mutateMu.Unlock()
	prev := s.Snapshot()
	cand := prev.ForManifest(cfg)
	if err := apply(cand); err != nil {
		return err
	}
	if s.Degraded() || len(prev.RouteToggles) != len(cand.RouteToggles) {
		if err := s.saveCandidateLocked(cand); err != nil {
			if rollback := restore(prev); rollback != nil {
				s.degraded.Store(true)
				return errors.Join(err, fmt.Errorf("restore previous state: %w", rollback))
			}
			return err
		}
	}
	if publish != nil {
		publish()
	}
	s.mu.Lock()
	s.state = cand
	s.degraded.Store(false)
	s.mu.Unlock()
	return nil
}

func (s *Store) ResetToggle(name string, authorize func() error) error {
	s.mutateMu.Lock()
	defer s.mutateMu.Unlock()
	if err := authorize(); err != nil {
		return err
	}
	prev := s.Snapshot()
	cand := cloneState(prev)
	delete(cand.RouteToggles, name)
	return s.commitLocked(prev, cand)
}
