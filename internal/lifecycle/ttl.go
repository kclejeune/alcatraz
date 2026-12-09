package lifecycle

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/kclejeune/alcatraz/api/v1alpha1"
)

const deadlineFile = "deadline.json"

type persistedDeadline struct {
	ExpiresAt time.Time `json:"expiresAt"`
}

// ResolveDeadline determines the expiry deadline for a cell.
// Persistent cells return nil. Ephemeral cells use override if provided; otherwise they
// read any previously persisted deadline from stateDir (so restarts never extend the TTL)
// or compute now+ttl and persist it atomically.
func ResolveDeadline(
	stateDir string,
	mode v1alpha1.LifecycleMode,
	ttl time.Duration,
	override *time.Time,
	now time.Time,
) (*time.Time, error) {
	if mode != v1alpha1.LifecycleEphemeral {
		return nil, nil
	}
	if override != nil {
		t := override.UTC()
		return &t, nil
	}
	if ttl <= 0 {
		ttl = v1alpha1.DefaultEphemeralTTL
	}
	if stateDir == "" {
		t := now.UTC().Add(ttl)
		return &t, nil
	}

	path := filepath.Join(stateDir, deadlineFile)
	data, err := os.ReadFile(path)
	if err == nil {
		var pd persistedDeadline
		if err := json.Unmarshal(data, &pd); err != nil {
			return nil, fmt.Errorf("parse persisted deadline %q: %w", path, err)
		}
		t := pd.ExpiresAt.UTC()
		return &t, nil
	}
	if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("read persisted deadline %q: %w", path, err)
	}

	deadline := now.UTC().Add(ttl)
	if err := writeDeadline(stateDir, deadline); err != nil {
		return nil, err
	}
	return &deadline, nil
}

// RenewDeadline explicitly replaces the persisted TTL deadline with now+ttl.
func RenewDeadline(stateDir string, ttl time.Duration, now time.Time) (time.Time, error) {
	if ttl <= 0 {
		return time.Time{}, errors.New("ttl must be positive")
	}
	deadline := now.UTC().Add(ttl)
	if err := writeDeadline(stateDir, deadline); err != nil {
		return time.Time{}, err
	}
	return deadline, nil
}

func writeDeadline(stateDir string, deadline time.Time) error {
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return fmt.Errorf("create state directory %q: %w", stateDir, err)
	}
	data, err := json.Marshal(persistedDeadline{ExpiresAt: deadline.UTC()})
	if err != nil {
		return err
	}
	dst := filepath.Join(stateDir, deadlineFile)
	f, err := os.CreateTemp(stateDir, ".deadline-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp deadline file: %w", err)
	}
	tmp := f.Name()
	if err := f.Chmod(0o600); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("chmod temp deadline file: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("write temp deadline file: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("close temp deadline file: %w", err)
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("commit deadline file %q: %w", dst, err)
	}
	return nil
}
