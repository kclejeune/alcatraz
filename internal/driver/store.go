package driver

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

// MemoryStore is an in-memory StateStore used for ephemeral cells.
type MemoryStore struct {
	mu   sync.RWMutex
	data map[string][]byte
}

// NewMemoryStore creates an empty in-memory StateStore.
func NewMemoryStore() *MemoryStore {
	return &MemoryStore{data: make(map[string][]byte)}
}

func (m *MemoryStore) Get(key string) ([]byte, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	v, ok := m.data[key]
	if !ok {
		return nil, ErrStateNotFound
	}
	return bytes.Clone(v), nil
}

func (m *MemoryStore) Set(key string, val []byte) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.data[key] = bytes.Clone(val)
	return nil
}

func (m *MemoryStore) Delete(key string) error {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.data, key)
	return nil
}

// FileStore persists driver state keys as individual files under a directory.
type FileStore struct {
	mu  sync.Mutex
	dir string
}

// NewFileStore creates a FileStore rooted at dir (creating it with 0700 permissions if needed).
func NewFileStore(dir string) (*FileStore, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, fmt.Errorf("create state directory %q: %w", dir, err)
	}
	return &FileStore{dir: dir}, nil
}

// Dir returns the backing directory path for drivers that persist files directly.
func (f *FileStore) Dir() string {
	return f.dir
}

func (f *FileStore) keyPath(key string) string {
	// Hex-encode keys so arbitrary driver state keys map safely to filenames.
	return filepath.Join(f.dir, hex.EncodeToString([]byte(key))+".state")
}

func (f *FileStore) Get(key string) ([]byte, error) {
	f.mu.Lock()
	defer f.mu.Unlock()
	data, err := os.ReadFile(f.keyPath(key))
	if errors.Is(err, os.ErrNotExist) {
		return nil, ErrStateNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("read state key %q: %w", key, err)
	}
	return data, nil
}

func (f *FileStore) Set(key string, val []byte) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	dst := f.keyPath(key)
	tmp := dst + ".tmp"
	if err := os.WriteFile(tmp, val, 0o600); err != nil {
		return fmt.Errorf("write temp state key %q: %w", key, err)
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("commit state key %q: %w", key, err)
	}
	return nil
}

func (f *FileStore) Delete(key string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	err := os.Remove(f.keyPath(key))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	return err
}
