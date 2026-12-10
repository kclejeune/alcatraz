package ui

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"

	"github.com/kclejeune/alcatraz/api/v1alpha1"
)

// State holds UI-managed overrides stored separately from declarative Cell YAML.
type State struct {
	RouteToggles  map[string]bool      `json:"routeToggles,omitempty"`
	DynamicRoutes []v1alpha1.RouteSpec `json:"dynamicRoutes,omitempty"`
}

// Store manages thread-safe access and atomic persistence of UI State.
type Store struct {
	mu       sync.RWMutex
	path     string
	state    State
	onChange func()
}

// SetOnChange registers a callback invoked after any persisted mutation succeeds.
func (s *Store) SetOnChange(fn func()) {
	s.mu.Lock()
	s.onChange = fn
	s.mu.Unlock()
}

func (s *Store) notifyChange() {
	s.mu.RLock()
	fn := s.onChange
	s.mu.RUnlock()
	if fn != nil {
		fn()
	}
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
	return s, nil
}

// Snapshot returns a copy of the current UI state.
func (s *Store) Snapshot() State {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cloneLocked()
}

// ToggleRoute flips the enabled state of routeName and persists the change atomically.
func (s *Store) ToggleRoute(routeName string, defaultEnabled bool) (bool, error) {
	s.mu.Lock()
	cur := defaultEnabled
	if v, ok := s.state.RouteToggles[routeName]; ok {
		cur = v
	}
	next := !cur
	cand := s.cloneLocked()
	cand.RouteToggles[routeName] = next
	if err := s.saveCandidateLocked(cand); err != nil {
		s.mu.Unlock()
		return cur, err
	}
	s.state = cand
	s.mu.Unlock()
	s.notifyChange()
	return next, nil
}

// UpsertDynamicRoute adds or updates a UI-managed route atomically.
func (s *Store) UpsertDynamicRoute(r v1alpha1.RouteSpec) error {
	return s.UpsertDynamicRouteValidated(r, nil)
}

// UpsertDynamicRouteValidated validates and persists a UI-managed route atomically under the store
// lock, preventing concurrent TOCTOU races across port/host validation.
func (s *Store) UpsertDynamicRouteValidated(
	r v1alpha1.RouteSpec,
	validate func(existing []v1alpha1.RouteSpec) error,
) error {
	s.mu.Lock()
	cand := s.cloneLocked()
	if validate != nil {
		if err := validate(cand.DynamicRoutes); err != nil {
			s.mu.Unlock()
			return err
		}
	}
	updated := false
	for i := range cand.DynamicRoutes {
		if cand.DynamicRoutes[i].Name == r.Name {
			cand.DynamicRoutes[i] = r
			updated = true
			break
		}
	}
	if !updated {
		cand.DynamicRoutes = append(cand.DynamicRoutes, r)
	}
	if err := s.saveCandidateLocked(cand); err != nil {
		s.mu.Unlock()
		return err
	}
	s.state = cand
	s.mu.Unlock()
	s.notifyChange()
	return nil
}

// DeleteDynamicRoute removes a UI-managed route by name atomically. Returns false if not found.
func (s *Store) DeleteDynamicRoute(name string) (bool, error) {
	s.mu.Lock()
	cand := s.cloneLocked()
	for i := range cand.DynamicRoutes {
		if cand.DynamicRoutes[i].Name == name {
			cand.DynamicRoutes = append(cand.DynamicRoutes[:i], cand.DynamicRoutes[i+1:]...)
			if err := s.saveCandidateLocked(cand); err != nil {
				s.mu.Unlock()
				return false, err
			}
			s.state = cand
			s.mu.Unlock()
			s.notifyChange()
			return true, nil
		}
	}
	s.mu.Unlock()
	return false, nil
}

func (s *Store) cloneLocked() State {
	toggles := make(map[string]bool, len(s.state.RouteToggles))
	for k, v := range s.state.RouteToggles {
		toggles[k] = v
	}
	dyn := append([]v1alpha1.RouteSpec(nil), s.state.DynamicRoutes...)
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
