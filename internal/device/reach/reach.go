// Package reach waits for a device to leave the network and come back, as after a reboot, by connecting
// to one of its TCP services; unlike ping it needs no privileges.
package reach

import (
	"context"
	"errors"
	"fmt"
	"net"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/hostlookup"
	"github.com/inode64/netbrida/internal/sleep"
)

const (
	probeTimeout = 2 * time.Second
	probeEvery   = 3 * time.Second
)

// ErrTimeout reports a device that did not change state in time.
var ErrTimeout = errors.New("device did not change state in time")

// ErrNotDown reports a device that did not leave the network in time, as one that ignored a reboot order, or before
// the run ended.
var ErrNotDown = errors.New("did not reboot")

// ErrNotBack reports a device that left the network and did not come back in time.
var ErrNotBack = errors.New("did not come back")

// Bounce waits until the device of req leaves the network and comes back, as after a reboot, probing the
// port of its address, or port when the address names none, and reporting each step.
func Bounce(ctx context.Context, req *action.Request, port string, downLimit, upLimit time.Duration) error {
	host, port := req.Device.HostPort(port)

	req.Statusf("%s: waiting for it to leave the network (up to %s)", req.Name, downLimit)

	gone, err := Down(ctx, host, port, downLimit)
	if err != nil {
		return fmt.Errorf("%s %w: %w", req.Name, ErrNotDown, err)
	}

	req.Printf("%s: off the network after %s; waiting for it to come back (up to %s)", req.Name,
		gone.Round(time.Second), upLimit)

	back, err := Up(ctx, host, port, upLimit)
	// The end of the run says nothing about the device.
	if err != nil && ctx.Err() != nil {
		return fmt.Errorf("%s: %w", req.Name, err)
	}

	if err != nil {
		return fmt.Errorf("%s %w: %w", req.Name, ErrNotBack, err)
	}

	req.Printf("%s: back after %s", req.Name, (gone + back).Round(time.Second))

	return nil
}

// Probe reports whether host accepts a TCP connection on port.
func Probe(ctx context.Context, host, port string) bool {
	return ProbeWithin(ctx, host, port, probeTimeout)
}

// ProbeWithin is Probe for a device that may take up to limit to accept the connection.
func ProbeWithin(ctx context.Context, host, port string, limit time.Duration) bool {
	dialer := new(net.Dialer)
	dialer.Timeout = limit

	conn, err := hostlookup.Dial(ctx, dialer, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return false
	}

	_ = conn.Close() //nolint:errcheck // Only the connection attempt matters.

	return true
}

// Down waits until host stops answering on port and returns how long it took.
func Down(ctx context.Context, host, port string, limit time.Duration) (time.Duration, error) {
	return wait(ctx, host, port, limit, false)
}

// Up waits until host answers on port and returns how long it took.
func Up(ctx context.Context, host, port string, limit time.Duration) (time.Duration, error) {
	return wait(ctx, host, port, limit, true)
}

// wait probes until host answers on port as up says. Once ctx ends every probe fails, so that ends the wait
// with its error instead of passing for a device that left.
func wait(ctx context.Context, host, port string, limit time.Duration, up bool) (time.Duration, error) {
	start := time.Now()

	for Probe(ctx, host, port) != up || ctx.Err() != nil {
		if ctx.Err() != nil {
			return time.Since(start), fmt.Errorf("wait for %s: %w", host, ctx.Err())
		}

		elapsed := time.Since(start)
		if elapsed > limit {
			return elapsed, fmt.Errorf("%w: %s after %s", ErrTimeout, host, elapsed.Round(time.Second))
		}

		err := sleep.For(ctx, probeEvery)
		if err != nil {
			return time.Since(start), fmt.Errorf("wait for %s: %w", host, err)
		}
	}

	return time.Since(start), nil
}
