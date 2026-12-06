//go:build unix

// Package filelock orders updates of files that are read, changed and written whole, by goroutines and by
// processes alike.
package filelock

import (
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
