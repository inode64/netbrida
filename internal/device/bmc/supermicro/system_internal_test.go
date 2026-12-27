package supermicro

import (
	"context"
	"errors"
	"net/http"
	"regexp"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/uniform"
)

// quickWait is a power wait that does not slow the tests down: the fake BMC changes state at once.
func quickWait() powerWait {
	return powerWait{
		poll:     time.Millisecond,
		on:       time.Second,
		graceful: 20 * time.Millisecond,
		force:    time.Second,
		gap:      0,
	}
}

func TestEventsReadsEveryPageOldestFirst(t *testing.T) {
	t.Parallel()

	_, address, caFile := newFake(t)
	req, out := request(t, address, caFile, map[string]any{"limit": 2})

	output := finish(t, req, out, events(t.Context(), req))

	lines := strings.Split(strings.TrimSpace(output), "\n")
	if len(lines) != 4 || !strings.Contains(lines[0], "2 of 3 entries of "+selPath+"/Entries") ||
		!strings.HasSuffix(lines[2], "Critical  Power Supply Failure") ||
		!strings.Contains(lines[3], "Fan 2 Lower Critical") {
		t.Fatalf("events output = %q", output)
	}

	req, out = request(t, address, caFile, map[string]any{"limit": 0})

	output = finish(t, req, out, events(t.Context(), req))
	if !strings.Contains(output, "3 of 3 entries") || !strings.Contains(output, "Chassis Intru") {
		t.Fatalf("events with limit 0 = %q", output)
	}
}

func TestPowerShowsAndWaitsForTheState(t *testing.T) {
	t.Parallel()

	fake, address, caFile := newFake(t)
	fake.systemTypes = `["On", "ForceOff", "GracefulShutdown", "ForceRestart"]`

	req, out := request(t, address, caFile, nil)

	output := finish(t, req, out, powerWith(t.Context(), req, quickWait()))
	if output != "bmc1: power On (reset types: On, ForceOff, GracefulShutdown, ForceRestart)\n" {
		t.Fatalf("power show = %q", output)
	}

	req, out = request(t, address, caFile, map[string]any{uniform.ParamState: "on"})

	output = finish(t, req, out, powerWith(t.Context(), req, quickWait()))
	if !strings.Contains(output, "already on; nothing sent") || len(fake.systemResets) != 0 {
		t.Fatalf("power on when on = %q, resets %v", output, fake.systemResets)
	}

	// Without PowerCycle, cycle cuts the power and turns it on again.
	req, out = request(t, address, caFile, map[string]any{uniform.ParamState: stateCycle})

	output = finish(t, req, out, powerWith(t.Context(), req, quickWait()))
	if strings.Join(fake.systemResets, " ") != "ForceOff On" || !strings.Contains(output, "power On (") {
		t.Fatalf("cycle sent %v, output %q", fake.systemResets, output)
	}

	// The fake ignores GracefulShutdown, as a system that does not shut down.
	req, _ = request(t, address, caFile, map[string]any{uniform.ParamState: "off"})

	err := powerWith(t.Context(), req, quickWait())
	if err == nil || !errors.Is(err, errPowerState) || !strings.Contains(err.Error(), "off with force") {
		t.Fatalf("graceful off error = %v; want errPowerState suggesting force", err)
	}

	req, out = request(t, address, caFile, map[string]any{uniform.ParamState: "off", "force": true})

	output = finish(t, req, out, powerWith(t.Context(), req, quickWait()))
	if fake.systemResets[len(fake.systemResets)-1] != "ForceOff" || !strings.Contains(output, "power Off (") {
		t.Fatalf("forced off sent %v, output %q", fake.systemResets, output)
	}

	req, _ = request(t, address, caFile, map[string]any{uniform.ParamState: stateCycle})

	err = powerWith(t.Context(), req, quickWait())
	if !errors.Is(err, errPowerState) {
		t.Fatalf("cycle of a server that is off error = %v; want errPowerState", err)
	}
}

// Once the power is cut, neither a lost answer nor a cancelled run may leave the server off.
func TestCycleTurnsTheServerOnAgainWhenCutShort(t *testing.T) {
	t.Parallel()

	for name, cut := range map[string]func(http.ResponseWriter, context.CancelFunc) bool{
		"lost answer": func(writer http.ResponseWriter, _ context.CancelFunc) bool {
			writer.WriteHeader(http.StatusInternalServerError)

			return true
		},
		"cancelled run": func(_ http.ResponseWriter, cancel context.CancelFunc) bool {
			cancel()

			return false
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			// cut takes the first read after the request that cuts the power.
			var requested, done atomic.Bool

			fake, address, caFile := newFakeBehind(t, func(writer http.ResponseWriter, request *http.Request) bool {
				if request.Method == http.MethodPost {
					requested.Store(true)

					return false
				}

				return requested.Load() && !done.Swap(true) && cut(writer, cancel)
			})
			fake.systemTypes = `["On", "ForceOff"]`

			req, _ := request(t, address, caFile, map[string]any{uniform.ParamState: stateCycle})
			err := powerWith(ctx, req, quickWait())

			if got := strings.Join(fake.systemResets, " "); got != "ForceOff On" {
				t.Fatalf("cycle sent %q and ended with %v; want ForceOff On", got, err)
			}
		})
	}
}

func TestPowerRefusesBadArguments(t *testing.T) {
	t.Parallel()

	for _, args := range []map[string]any{{uniform.ParamState: "reset"}, {uniform.ParamState: "on", "force": true}} {
		req, _ := request(t, "192.0.2.30", "", args)

		err := powerWith(t.Context(), req, quickWait())
		if !errors.Is(err, action.ErrArguments) {
			t.Fatalf("power(%v) error = %v; want ErrArguments", args, err)
		}
	}
}

func TestPowerAndUIDNeedMoreAccessToChange(t *testing.T) {
	t.Parallel()

	for _, spec := range Specs() {
		switch spec.Name {
		case "power", "uid":
		default:
			continue
		}

		show, change := action.NewArgs(), action.NewArgs()
		change.Set(uniform.ParamState, "off")

		if spec.Needs(show) != config.LevelRead || spec.Needs(change) < config.LevelWrite {
			t.Fatalf("%s needs %s to show and %s to change", spec.Name, spec.Needs(show), spec.Needs(change))
		}

		// A mistyped state is refused by the level before the function sees it.
		typo := action.NewArgs()
		typo.Set(uniform.ParamState, "shwo")

		if spec.Needs(typo) != spec.Needs(change) {
			t.Fatalf("%s needs %s for an unknown state", spec.Name, spec.Needs(typo))
		}
	}
}

func TestUIDBlinksWithTheETag(t *testing.T) {
	t.Parallel()

	fake, address, caFile := newFake(t)
	fake.led = "Off"

	req, out := request(t, address, caFile, map[string]any{uniform.ParamState: "blink"})

	output := finish(t, req, out, uid(t.Context(), req))
	if output != "bmc1: UID Blinking ("+systemPath+" IndicatorLED)\n" ||
		!strings.Contains(strings.Join(fake.changes, "\n"), `PATCH `+systemPath+` "sys1" {"IndicatorLED":"Blinking"}`) {
		t.Fatalf("uid blink = %q, changes %v", output, fake.changes)
	}

	fake.led = ""
	req, _ = request(t, address, caFile, nil)

	err := uid(t.Context(), req)
	if !errors.Is(err, errUnexpected) && !errors.Is(err, errUnsupported) {
		t.Fatalf("uid without a light error = %v", err)
	}
}

func TestClockComparesTheManagerTime(t *testing.T) {
	t.Parallel()

	fake, address, caFile := newFake(t)
	fake.dateTime = time.Now().Add(-90 * time.Second).UTC().Format(time.RFC3339)

	req, out := request(t, address, caFile, nil)

	output := finish(t, req, out, clock(t.Context(), req))
	// The device shows whole seconds, so the drift may come out a second either way.
	if !strings.Contains(output, "shown:  DateTime "+fake.dateTime) ||
		!regexp.MustCompile(`drift: +device 1m(29|30|31)s behind this host \(±1s\)`).MatchString(output) {
		t.Fatalf("clock output = %q", output)
	}

	fake.dateTime = "not a time"
	req, _ = request(t, address, caFile, nil)

	err := clock(t.Context(), req)
	if !errors.Is(err, errUnsupported) {
		t.Fatalf("clock with a bad DateTime error = %v; want errUnsupported", err)
	}
}
