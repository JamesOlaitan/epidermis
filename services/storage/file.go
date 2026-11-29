package storage

import (
	"encoding/json"
	"errors"
	"github.com/JamesOlaitan/epidermis/services/protocol"
	"github.com/JamesOlaitan/epidermis/services/registry"
	"io"
	"os"
	"path/filepath"
)

// OpenFile opens the local development store under an exclusive process lock.
func OpenFile(path string, initial registry.Snapshot, now func() uint64) (*Store, error) {
	canonical, err := canonicalStatePath(path)
	if err != nil {
		return nil, err
	}
	lock, err := lockFile(canonical + ".lock")
	if err != nil {
		return nil, err
	}
	store := NewMemory(initial, now)
	store.path, store.lock = canonical, lock
	if err := store.loadState(); err != nil {
		store.Close()
		return nil, err
	}
	return store, nil
}

// canonicalStatePath gives file and directory aliases the same lock and replacement target.
func canonicalStatePath(path string) (string, error) {
	absolute, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(filepath.Dir(absolute), 0700); err != nil {
		return "", err
	}
	if _, err := os.Lstat(absolute); err == nil {
		// Resolve before deriving the lock name; writes must also keep this target.
		return filepath.EvalSymlinks(absolute)
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", err
	}
	parent, err := filepath.EvalSymlinks(filepath.Dir(absolute))
	if err != nil {
		return "", err
	}
	return filepath.Join(parent, filepath.Base(absolute)), nil
}

// Close releases the store's process lock.
func (s *Store) Close() error {
	if s.lock == nil {
		return nil
	}
	return s.lock.Close()
}

// loadState restores a previous local service state.
func (s *Store) loadState() error {
	file, err := os.Open(s.path)
	if errors.Is(err, os.ErrNotExist) {
		// Bootstrap metadata is used only to create a new state file.
		if err := s.data.Registry.Validate(s.now()); err != nil {
			return err
		}
		return s.persistState(s.data)
	}
	if err != nil {
		return err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return err
	}
	if info.Size() > 64<<20 {
		return errors.New("service state exceeds local storage limit")
	}
	decoder := json.NewDecoder(io.LimitReader(file, 64<<20))
	decoder.DisallowUnknownFields()
	var restored state
	if err := decoder.Decode(&restored); err != nil {
		return err
	}
	if restored.Version != 1 || restored.Sessions == nil {
		return errors.New("unsupported service state")
	}
	if err := decoder.Decode(new(any)); err != io.EOF {
		return errors.New("invalid trailing service state")
	}
	// An expired persisted snapshot may still be refreshed through the admin API.
	if err := restored.Registry.ValidateStructure(); err != nil {
		return err
	}
	s.data = restored
	return nil
}

// persistState writes a complete state snapshot before a transaction becomes visible.
func (s *Store) persistState(next state) error {
	if s.path == "" {
		return nil
	}
	bytes, err := json.Marshal(next)
	if err != nil {
		return err
	}
	if len(bytes) > 64<<20 {
		return &protocol.Error{Code: "storage_full"}
	}
	temporary, err := writeTemporaryFile(filepath.Dir(s.path), bytes)
	if err != nil {
		return err
	}
	defer os.Remove(temporary)
	if err := os.Rename(temporary, s.path); err != nil {
		return err
	}
	return syncDirectory(filepath.Dir(s.path))
}

// writeTemporaryFile flushes private state to a replacement file.
func writeTemporaryFile(directory string, data []byte) (string, error) {
	file, err := os.CreateTemp(directory, ".epidermis-state-*")
	if err != nil {
		return "", err
	}
	name := file.Name()
	if _, err = file.Write(data); err == nil {
		err = file.Sync()
	}
	closeErr := file.Close()
	if err == nil {
		err = closeErr
	}
	if err != nil {
		os.Remove(name)
		return "", err
	}
	return name, nil
}

// syncDirectory flushes the replacement file's directory entry.
func syncDirectory(path string) error {
	directory, err := os.Open(path)
	if err != nil {
		return err
	}
	defer directory.Close()
	return directory.Sync()
}
