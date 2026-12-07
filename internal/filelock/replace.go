package filelock

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
)

// ErrHeld tells that another process holds a lock that TryLock wanted.
var ErrHeld = errors.New("held by another process")

// Replace replaces path atomically with an owner-only file, so a reader never sees half of it.
func Replace(path string, data []byte) error {
	temp, err := os.CreateTemp(filepath.Dir(path), "."+filepath.Base(path)+".*")
	if err != nil {
		return fmt.Errorf("create a file next to %s: %w", path, err)
	}

	name := temp.Name()

	_, err = temp.Write(data)
	if err == nil {
		err = temp.Sync()
	}

	closeErr := temp.Close()
	if err == nil {
		err = closeErr
	}

	if err == nil {
		err = os.Rename(name, path)
	}

	if err != nil {
		_ = os.Remove(name) //nolint:errcheck // Best-effort cleanup; err already reports the failure.

		return fmt.Errorf("write %s: %w", path, err)
	}

	return nil
}
