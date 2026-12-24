package filelock

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/inode64/netbrida/internal/sleep"
)

// waitPoll is how often Wait asks for a lock that another holds.
const waitPoll = 100 * time.Millisecond

// Wait is TryLock that waits for another holder to finish, unless ctx ends first. A blocking flock would not
// end with ctx.
func Wait(ctx context.Context, path string) (func(), error) {
	for {
		release, err := TryLock(path)
		if !errors.Is(err, ErrHeld) {
			return release, err
		}

		err = sleep.For(ctx, waitPoll)
		if err != nil {
			return nil, fmt.Errorf("wait for %s: %w", path, err)
		}
	}
}
