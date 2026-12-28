package switches_test

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/switches"
	"github.com/inode64/netbrida/internal/device/switches/switchtest"
	"github.com/inode64/netbrida/internal/device/uniform"
)

const (
	faultBefore    = "before"
	faultCancelled = "cancelled"
	faultInvalid   = "invalid"
)

func portArgs(state string) action.Args {
	args := action.NewArgs()
	args.Set("port", "Gi1/0/2")
	args.Set("state", state)

	return args
}

func TestPortControlReadsWritesAndVerifies(t *testing.T) {
	t.Parallel()

	for _, state := range []string{"", uniform.StateShow, uniform.StateEnable, uniform.StateDisable} {
		for _, before := range []bool{false, true} {
			req, output := switchtest.Request(t, switches.TPLinkNew, "192.0.2.1", t.TempDir(), portArgs(state))
			actual, reads, writes := before, 0, 0
			err := switches.ControlPort(t.Context(), req, func(context.Context) (bool, error) {
				reads++

				return actual, nil
			}, func(_ context.Context, enabled bool) error {
				writes++
				actual = enabled

				return nil
			})
			flush := req.Masker.Flush()
			changed := state == uniform.StateDisable && before || state == uniform.StateEnable && !before

			wantWrites := 0
			if changed {
				wantWrites = 1
			}

			if err != nil || flush != nil || writes != wantWrites || reads != 1+wantWrites ||
				changed && !strings.Contains(output.String(), "verified; not saved") {
				t.Fatalf(
					"%s from %v: reads=%d writes=%d result=%q err=%v flush=%v",
					state,
					before,
					reads,
					writes,
					output,
					err,
					flush,
				)
			}
		}
	}
}

func TestPortControlNeverClaimsAnUnverifiedChange(t *testing.T) {
	t.Parallel()

	for _, fault := range []string{faultBefore, "write", "after", "ignored", faultCancelled, faultInvalid} {
		t.Run(fault, func(t *testing.T) {
			t.Parallel()
			testPortFault(t, fault)
		})
	}
}

func testPortFault(t *testing.T, fault string) {
	t.Helper()

	args := portArgs(uniform.StateDisable)
	if fault == faultInvalid {
		args.Set("state", "disconnect-all")
	}

	req, output := switchtest.Request(t, switches.TPLinkNew, "192.0.2.1", t.TempDir(), args)
	reads, writes := 0, 0

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	if fault == faultCancelled {
		cancel()
	}

	err := switches.ControlPort(ctx, req, func(context.Context) (bool, error) {
		reads++
		if fault == faultBefore || fault == "after" && reads > 1 {
			return false, context.DeadlineExceeded
		}

		return true, nil
	}, func(context.Context, bool) error {
		writes++

		if fault == "write" {
			return context.DeadlineExceeded
		}

		return nil
	})

	flush := req.Masker.Flush()
	if err == nil || flush != nil || strings.Contains(output.String(), "verified") ||
		(fault == faultBefore || fault == faultInvalid || fault == faultCancelled) && writes != 0 {
		t.Fatalf("%s: err=%v writes=%d output=%q flush=%v", fault, err, writes, output, flush)
	}
}

func TestPortStateRequiresWriteOnlyForChanges(t *testing.T) {
	t.Parallel()

	called := false
	spec := switches.PortStateSpec(
		switches.TPLinkNew,
		func(context.Context, *action.Request) error {
			called = true

			return nil
		},
	)

	for _, state := range []string{"", uniform.StateShow, uniform.StateEnable, uniform.StateDisable, "typo"} {
		args := portArgs(state)

		want := config.LevelWrite
		if state == "" || state == uniform.StateShow {
			want = config.LevelRead
		}

		if spec.Needs(args) != want {
			t.Fatalf("state %s needs %v", state, spec.Needs(args))
		}
	}

	for _, args := range []action.Args{action.NewArgs(), portArgs("typo")} {
		req, _ := switchtest.Request(t, switches.TPLinkNew, "192.0.2.1", t.TempDir(), args)

		err := spec.Run(t.Context(), req)
		if !errors.Is(err, action.ErrArguments) || called {
			t.Fatalf("invalid args: %v, called=%v", err, called)
		}
	}
}

func TestUnknownAdministrativeStateIsNotEnabled(t *testing.T) {
	t.Parallel()

	for _, name := range []string{"missing", "Gi1/0/2"} {
		_, err := switches.PortEnabled(map[string]string{"Gi1/0/2": "testing"}, name, "enabled", "disabled")
		if err == nil {
			t.Fatalf("accepted %s", name)
		}
	}
}

// A page without ports, as the login page after the switch dropped the session, tells nothing about the port asked for.
func TestNoPortsReadIsNoWrongArgument(t *testing.T) {
	t.Parallel()

	_, err := switches.PortEnabled(map[string]string{}, "eth1/0/1", "enabled", "disabled")
	if !errors.Is(err, switches.ErrUnexpected) || errors.Is(err, action.ErrArguments) {
		t.Errorf("PortEnabled() of a switch that listed no port = %v; want ErrUnexpected", err)
	}
}
