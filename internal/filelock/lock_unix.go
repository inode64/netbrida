//go:build unix

// Package filelock orders updates of files that are read, changed and written whole, by goroutines and by
// processes alike.
package filelock

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// Dir takes an exclusive lock on the directory of path, held until the returned function runs, so updates by
// goroutines and by processes come one after another. A lock on path itself would not hold where an update
// replaces the file by renaming another over it.
func Dir(path string) (func(), error) {
	dir, err := os.Open(filepath.Dir(path))
	if err != nil {
		return nil, fmt.Errorf("lock %s: %w", path, err)
	}

	err = syscall.Flock(int(dir.Fd()), syscall.LOCK_EX)
	if err != nil {
		_ = dir.Close() //nolint:errcheck // The lock error is the one to report.

		return nil, fmt.Errorf("lock %s: %w", path, err)
	}

	// Closing the directory releases the lock.
	return func() { _ = dir.Close() }, nil //nolint:errcheck // Nothing was written through it.
}

// ErrHeld tells that another process holds a lock that TryLock wanted.
var ErrHeld = errors.New("held by another process")

// TryLock takes an exclusive lock on the file at path, created owner-only if missing, held until the
// returned function runs or the process ends; another holder makes it fail at once with ErrHeld. The file
// is never replaced, so a lock on it holds, and other files of its directory stay free for Dir.
func TryLock(path string) (func(), error) {
	//nolint:gosec // The path is the state directory the configuration names.
	file, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, fmt.Errorf("lock %s: %w", path, err)
	}

	err = syscall.Flock(int(file.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if errors.Is(err, syscall.EWOULDBLOCK) {
		err = ErrHeld
	}

	if err != nil {
		_ = file.Close() //nolint:errcheck // The lock error is the one to report.

		return nil, fmt.Errorf("lock %s: %w", path, err)
	}

	return func() { _ = file.Close() }, nil //nolint:errcheck // Nothing was written through it.
}
