//go:build unix

package filelock_test

import (
	"errors"
	"path/filepath"
	"testing"

	"github.com/inode64/netbrida/internal/filelock"
)

func TestTryLockKeepsASecondHolderOutButNotTheDirectory(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "monitor.lock")

	release, err := filelock.TryLock(path)
	if err != nil {
		t.Fatal(err)
	}

	_, err = filelock.TryLock(path)
	if !errors.Is(err, filelock.ErrHeld) {
		t.Fatalf("second TryLock = %v; want ErrHeld", err)
	}

	// Updates of the other files of the directory go on while the lock is held.
	unlock, err := filelock.Dir(filepath.Join(dir, "lan.json"))
	if err != nil {
		t.Fatal(err)
	}

	unlock()
	release()

	again, err := filelock.TryLock(path)
	if err != nil {
		t.Fatalf("TryLock after release = %v", err)
	}

	again()
}
