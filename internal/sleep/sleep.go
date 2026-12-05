// Package sleep waits without outliving the run: a pause between console commands, polls of a rebooting
// device and retries all end as soon as their context does.
package sleep

import (
	"context"
	"fmt"
	"time"
)

// For sleeps for wait unless ctx ends first, and then returns its error.
func For(ctx context.Context, wait time.Duration) error {
	timer := time.NewTimer(wait)
	defer timer.Stop()

	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("pause: %w", ctx.Err())
	}
}
