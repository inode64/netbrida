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
