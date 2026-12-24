//go:build unix

package filelock_test

import (
	"context"
	"errors"
	"path/filepath"
	"testing"
	"testing/synctest"
	"time"

	"github.com/inode64/netbrida/internal/filelock"
)

func TestWaitTakesTheLockOnceItIsFreeAndEndsWithItsContext(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "turn.lock")

	synctest.Test(t, func(t *testing.T) {
		release, err := filelock.Wait(t.Context(), path)
		if err != nil {
			t.Fatal(err)
		}

		short, cancel := context.WithTimeout(t.Context(), time.Second)
		defer cancel()

		_, err = filelock.Wait(short, path)
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("Wait for a held lock = %v; want the deadline of its context", err)
		}

		time.AfterFunc(time.Minute, release)

		start := time.Now()

		again, err := filelock.Wait(t.Context(), path)
		if err != nil {
			t.Fatal(err)
		}

		again()

		if waited := time.Since(start); waited < time.Minute || waited > time.Minute+time.Second {
			t.Errorf("Wait took the lock after %s; want a minute", waited)
		}
	})
}
