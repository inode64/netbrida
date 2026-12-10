package switches_test

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/switches"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/secret"
)

func consoleClock(t *testing.T, command, transcript string) (string, error) {
	t.Helper()

	cfg, err := config.Parse([]byte("devices: {}\n"))
	if err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer

	req := action.NewRequest(cfg, "sw1", nil, action.NewArgs(), secret.NewMasker(&out))
	err = switches.ConsoleClock(t.Context(), req, command, func(context.Context) (string, error) {
		return transcript, nil
	})

	flushErr := req.Masker.Flush()
	if flushErr != nil {
		t.Fatal(flushErr)
	}

	return out.String(), err
}

func TestConsoleClockReadsTheAnswerAfterTheCommand(t *testing.T) {
	t.Parallel()

	// The banner carries a date of its own, which must not count as a second clock.
	output, err := consoleClock(t, "show clock",
		"Last login 2026-11-30 08:00:00\nsw1# show clock\n2026-12-01T09:32:24+01:00\nsw1# exit\n")
	if err != nil {
		t.Fatal(err)
	}

	for _, want := range []string{"shown:  2026-12-01T09:32:24+01:00", "drift:  device ", "behind this host"} {
		if !strings.Contains(output, want) {
			t.Errorf("clock output = %q; want %q", output, want)
		}
	}

	_, err = consoleClock(t, "show clock", "sw1# show clock\n% Unknown command\nsw1# exit\n")
	if !errors.Is(err, uniform.ErrNoClock) {
		t.Fatalf("clock of an unknown command error = %v; want ErrNoClock", err)
	}
}

// The console of the FS S3900 has no show clock: the clock is the current time show version ends with, after
// the date the firmware was compiled, and its seconds go without a leading zero.
func TestConsoleClockReadsTheCurrentTimeOfShowVersion(t *testing.T) {
	t.Parallel()

	output, err := consoleClock(t, "show version", "sw1>enable\nsw1#show version\n"+
		"S3900-24F4S-R Software, Version 2.2.0F Build 159394, RELEASE SOFTWARE\n"+
		"Compiled: 2026-7-9 16:40:19 by SYS, Image text-base: 0x80010000\n"+
		"sw1 uptime is 35:00:21:48, The current time: 2026-12-10 17:35:3\n"+
		" Reboot history information:\n  No. 1: System is rebooted by power-on\nsw1#exit\nsw1>exit\n")
	if err != nil {
		t.Fatal(err)
	}

	for _, want := range []string{"device: 2026-12-10 17:35:03 ", "shown:  sw1 uptime is 35:00:21:48, The current"} {
		if !strings.Contains(output, want) {
			t.Errorf("clock output = %q; want %q", output, want)
		}
	}
}

// The console of D-Link DGS-1210 6.x switches has no show time: the clock is the System Time line of show
// switch, day first, next to the running time, which is not a clock.
func TestConsoleClockReadsTheSystemTimeOfShowSwitch(t *testing.T) {
	t.Parallel()

	output, err := consoleClock(t, "show switch", "DGS-1210-10P> show switch\n"+
		"System name                       : SW1\n"+
		"System up time                    : 5 days, 19 hrs, 43 min, 1 secs\n"+
		"System Time                       : 16/11/2026 07:54:16\n"+
		"System firmware version           : 6.33.004\n\nDGS-1210-10P> logout\n")
	if err != nil {
		t.Fatal(err)
	}

	for _, want := range []string{"device: 2026-11-16 07:54:16 ", "shown:  System Time ", "16/11/2026 07:54:16"} {
		if !strings.Contains(output, want) {
			t.Errorf("clock output = %q; want %q", output, want)
		}
	}
}
