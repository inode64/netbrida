package sleep_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/inode64/netbrida/internal/sleep"
)

func TestForWaitsUnlessTheContextEnds(t *testing.T) {
	t.Parallel()

	err := sleep.For(t.Context(), time.Millisecond)
	if err != nil {
		t.Fatalf("For a millisecond = %v", err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	start := time.Now()

	err = sleep.For(ctx, time.Hour)
	if !errors.Is(err, context.Canceled) || time.Since(start) > time.Second {
		t.Fatalf("For an hour with an ended context = %v after %s", err, time.Since(start))
	}
}
