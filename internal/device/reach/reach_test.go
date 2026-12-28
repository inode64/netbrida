package reach_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/reach"
	"github.com/inode64/netbrida/internal/secret"
)

func request(t *testing.T, address string) *action.Request {
	t.Helper()

	cfg, err := config.Parse(fmt.Appendf(nil, "global:\n  user: admin\n  password: Secret123\n"+
		"devices:\n  sw1:\n    address: %q\n    type: switch\n", address))
	if err != nil {
		t.Fatal(err)
	}

	return action.NewRequest(cfg, "sw1", cfg.Devices["sw1"], action.NewArgs(), secret.NewMasker(io.Discard))
}

// A device that never left tells a reboot order that did nothing; one that left and stayed away tells a device
// that did not come back. The callers advise differently on each, so neither error may pass for the other.
func TestBounceTellsNotRebootedFromNotBack(t *testing.T) {
	t.Parallel()

	var listen net.ListenConfig

	stays, err := listen.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = stays.Close() }) //nolint:errcheck // Test cleanup.

	err = reach.Bounce(t.Context(), request(t, stays.Addr().String()), "", 0, 0)
	if !errors.Is(err, reach.ErrNotDown) || errors.Is(err, reach.ErrNotBack) {
		t.Errorf("Bounce() on a device that stays up = %v; want ErrNotDown only", err)
	}

	gone, err := listen.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	address := gone.Addr().String()

	err = gone.Close()
	if err != nil {
		t.Fatal(err)
	}

	err = reach.Bounce(t.Context(), request(t, address), "", 0, 0)
	if !errors.Is(err, reach.ErrNotBack) || errors.Is(err, reach.ErrNotDown) {
		t.Errorf("Bounce() on a device that stays away = %v; want ErrNotBack only", err)
	}
}

// The end of the run says nothing about a device that left, on which the callers would then advise.
func TestBounceOfARunThatEndsBlamesNoDevice(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()

	// Nothing listens there: the device is off the network from the start.
	err := reach.Bounce(ctx, request(t, "127.0.0.1:1"), "", time.Minute, time.Minute)
	if !errors.Is(err, context.DeadlineExceeded) || errors.Is(err, reach.ErrNotBack) {
		t.Errorf("Bounce() of a run that ended = %v; want only its error", err)
	}
}

// Once the run ends every probe fails at once, which must not read as the device leaving the network.
func TestDownFailsWhenTheRunEnds(t *testing.T) {
	t.Parallel()

	var listen net.ListenConfig

	stays, err := listen.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = stays.Close() }) //nolint:errcheck // Test cleanup.

	host, port, err := net.SplitHostPort(stays.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	_, err = reach.Down(ctx, host, port, time.Minute)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("Down() after the run ended = %v; want context.Canceled", err)
	}
}
