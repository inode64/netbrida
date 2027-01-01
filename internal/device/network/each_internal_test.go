package network

import (
	"context"
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/uniform"
)

// eachSpecs stand for the functions of the families: the switch clock is a minute ahead, with the time zone and
// summer time of its time function, and takes the time; the UPS clock is on time but its summer time differs,
// and the UPS has no time function; the switch backs up and the UPS backup fails.
func eachSpecs() []*action.Spec {
	clockAt := func(drift time.Duration, differs []string) uniform.Run {
		return func(_ context.Context, req *action.Request) error {
			now := time.Now()
			uniform.PrintClock(req, &uniform.Reading{
				Rule: &uniform.Rule{Err: nil, Differs: differs}, Before: now, After: now,
				Answer: uniform.Answer{Time: now.Add(drift), Shown: "", Note: "", Zoned: true},
			})

			return nil
		}
	}

	return []*action.Spec{
		uniform.ClockSpec(config.KindSwitch, []string{famX}, "", clockAt(time.Minute, nil)),
		uniform.ClockSpec(config.KindUPS, []string{apcNMC}, "", clockAt(0, []string{"DST is off, not on"})),
		uniform.BackupSpec(config.KindSwitch, []string{famX}, "", func(_ context.Context, req *action.Request) error {
			req.Printf("%s: backup in sw-a.cfg", req.Name)

			return nil
		}),
		uniform.BackupSpec(config.KindUPS, []string{apcNMC}, "", func(context.Context, *action.Request) error {
			return errFixture
		}),
		{
			Run: func(_ context.Context, req *action.Request) error {
				req.Printf("%s: SNTP from this host, saved", req.Name)

				return nil
			},
			Kind: config.KindSwitch, Name: timeFunction, Summary: "Set the time.", Families: []string{famX},
			Params: nil, Change: nil, Level: config.LevelWrite,
		},
	}
}

func runEachFunction(t *testing.T, function string, limit config.Level, args map[string]any) (string, error) {
	t.Helper()

	tested := &functions{
		knock:   nil,
		dhcp:    nil,
		dns:     nil,
		poison:  nil,
		ipv6:    nil,
		hostKey: nil, certificate: nil, redirects: nil, sip: nil,
		connect:     nil,
		probe:       nil,
		arp:         "",
		vendorFiles: nil,
		own:         nil,
		now:         nil,
		wait:        nil,
		sys:         "",
		listen:      nil,
		leaseFiles:  nil,
	}

	return runInFleet(t, tested, eachSpecs(), function, limit, args, nil)
}

func matchLines(t *testing.T, output string, want []string) {
	t.Helper()

	lines := strings.Split(strings.TrimSuffix(output, "\n"), "\n")
	if len(lines) != len(want) {
		t.Fatalf("output has %d lines; want %d:\n%s", len(lines), len(want), output)
	}

	for index, pattern := range want {
		if !regexp.MustCompile(pattern).MatchString(lines[index]) {
			t.Fatalf("line %d = %q; want %s\n%s", index, lines[index], pattern, output)
		}
	}
}

func TestClockListsTheFarthestFirst(t *testing.T) {
	t.Parallel()

	output, err := runEachFunction(t, "clock", config.LevelRead, map[string]any{paramMaxDrift: "30"})
	if err != nil {
		t.Fatal(err)
	}

	matchLines(t, output, []string{
		`^DEVICE +TYPE +DRIFT +RULE +STATE$`,
		`^sw-a +switch +\+1m0s +ok +BEYOND 30s$`,
		`^ups-[ab] +ups +\+0s +wrong +ok$`,
		`^ups-[ab] +ups +\+0s +wrong +ok$`,
		`^bmc-a +bmc +- +- +failed: .*needs a family$`,
		`^4 devices: 1 beyond 30s, 1 without a reading, 2 with a wrong time zone or summer time$`,
	})

	_, err = runEachFunction(t, "clock", config.LevelRead, map[string]any{paramMaxDrift: "soon"})
	if !errors.Is(err, action.ErrArguments) {
		t.Fatalf("clock with max_drift soon error = %v; want ErrArguments", err)
	}
}

// The UPS clocks are on time, but their summer time differs: time-sync takes them too and, as their family has
// no time function, lists them to set by hand.
func TestTimeSyncCorrectsTheDevicesBeyondTheLimitOrWithAnotherRule(t *testing.T) {
	t.Parallel()

	// Only the BMC, whose clock was not read, is a failure: a family without a time function is not.
	output, err := runEachFunction(t, "time-sync", config.LevelWrite, nil)
	if !errors.Is(err, errUndone) || !strings.Contains(err.Error(), "1 of 4") {
		t.Fatalf("time-sync with a clock not read error = %v; want errUndone with 1 of 4", err)
	}

	lines := strings.SplitAfter(output, "summer time\n")
	if len(lines) != 2 {
		t.Fatalf("time-sync output without its summary:\n%s", output)
	}

	matchLines(t, lines[1], []string{
		`^sw-a: SNTP from this host, saved$`,
		`^ups-[ab]: no time function for its family; set its time by hand$`,
		`^ups-[ab]: no time function for its family; set its time by hand$`,
	})

	output, err = runEachFunction(t, "time-sync", config.LevelWrite, map[string]any{
		"type":        "switch",
		paramMaxDrift: "2m",
	})
	if err != nil || !strings.HasSuffix(output, "\nno device beyond 2m0s or with a wrong time zone or summer "+
		"time: nothing to correct\n") {
		t.Fatalf("time-sync of the switch within 2m = %v:\n%s", err, output)
	}

	_, err = runEachFunction(t, "time-sync", config.LevelRead, nil)
	if !errors.Is(err, action.ErrDenied) {
		t.Fatalf("time-sync with read access error = %v; want ErrDenied", err)
	}
}

func unreadClock(drift time.Duration) *action.Spec {
	return uniform.ClockSpec(config.KindSwitch, []string{famX}, "", func(_ context.Context, req *action.Request) error {
		now := time.Now()
		uniform.PrintClock(req, &uniform.Reading{
			Rule: &uniform.Rule{Err: errFixture, Differs: nil}, Before: now, After: now,
			Answer: uniform.Answer{Time: now.Add(drift), Shown: "", Note: "", Zoned: true},
		})

		return nil
	})
}

// A device whose family reads the rule and could not this time is not one whose family does not read it.
func TestAClockWithoutItsRuleIsToldAndFailsTheSync(t *testing.T) {
	t.Parallel()

	specs := []*action.Spec{unreadClock(0)}
	switches := map[string]any{paramType: string(config.KindSwitch)}

	output, err := runInFleet(t, new(functions), specs, "clock", config.LevelRead, switches, nil)
	if err != nil || !regexp.MustCompile(`(?m)^sw-a +switch +\+0s +unread +ok$`).MatchString(output) {
		t.Fatalf("clock without the rule = %v\n%s", err, output)
	}

	output, err = runInFleet(t, new(functions), specs, "time-sync", config.LevelWrite, switches, nil)
	if !errors.Is(err, errUndone) {
		t.Fatalf("time-sync without the rule = %v; want errUndone\n%s", err, output)
	}
}

func TestTimeSyncCountsAnUnreadRuleOnceEvenBeyondTheLimit(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		err  error
		name string
	}{
		{name: "time applied", err: nil},
		{name: "time failed", err: errFixture},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			specs := []*action.Spec{unreadClock(time.Minute), {
				Run: func(_ context.Context, req *action.Request) error {
					req.Printf("%s: time applied", req.Name)

					return test.err
				},
				Kind: config.KindSwitch, Name: timeFunction, Summary: "Set the time.", Families: []string{famX},
				Params: nil, Change: nil, Level: config.LevelWrite,
			}}
			switches := map[string]any{paramType: string(config.KindSwitch)}

			output, err := runInFleet(t, new(functions), specs, "time-sync", config.LevelWrite, switches, nil)
			if !errors.Is(err, errUndone) || !strings.Contains(err.Error(), "1 of 1 failed") ||
				!strings.Contains(output, test.name) {
				t.Fatalf("time-sync with unread rule = %v, want one failed device\n%s", err, output)
			}
		})
	}
}

func TestBackupTakesEveryBackupAndListsTheFailures(t *testing.T) {
	t.Parallel()

	output, err := runEachFunction(t, "backup", config.LevelBackup, nil)
	if !errors.Is(err, errUndone) || !strings.Contains(err.Error(), "3 of 4") {
		t.Fatalf("backup with failures error = %v; want errUndone with 3 of 4", err)
	}

	matchLines(t, output, []string{
		`^sw-a: backup in sw-a.cfg$`,
		`^4 devices: 1 backed up, 3 failed, 0 without a backup function$`,
		`^  bmc-a: .*needs a family$`,
		`^  ups-a: fixture error$`,
		`^  ups-b: fixture error$`,
		`^  disabled: sw-paused$`,
	})

	_, err = runEachFunction(t, "backup", config.LevelBackup, map[string]any{paramType: string(config.KindSwitch)})
	if err != nil {
		t.Fatalf("backup of the switch alone error = %v; want none", err)
	}
}

// The copies already saved are files on this host: a run that ends early still tells which.
func TestBackupThatIsCancelledTellsWhatItSaved(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	specs := []*action.Spec{
		uniform.BackupSpec(config.KindSwitch, []string{famX}, "", func(_ context.Context, req *action.Request) error {
			req.Printf("%s: backup in sw-a.cfg", req.Name)

			return nil
		}),
		uniform.BackupSpec(config.KindUPS, []string{apcNMC}, "", func(ctx context.Context, _ *action.Request) error {
			cancel()

			return ctx.Err()
		}),
	}

	output, err := runInFleetIn(ctx, t, new(functions), specs, "backup", config.LevelBackup,
		map[string]any{paramParallel: 1}, nil)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("backup that is cancelled error = %v", err)
	}

	matchLines(t, output, []string{
		`^sw-a: backup in sw-a.cfg$`,
		`^4 devices: 1 backed up, 3 failed, 0 without a backup function$`,
		`^  bmc-a: .*needs a family$`,
		`^  ups-a: context canceled$`,
		`^  ups-b: not started`,
		`^  disabled: sw-paused$`,
	})
}

func TestBackupSkipsDisabledDevicesAndContinuesAfterAFailure(t *testing.T) {
	t.Parallel()

	cfg, err := config.Parse([]byte(`global: {user: admin}
devices:
  sw1: {type: switch, address: 192.0.2.1, tags: [rack]}
  sw2: {type: switch, address: 192.0.2.2, tags: [rack], disabled: true}
  sw3: {type: switch, address: 192.0.2.3, tags: [rack]}
  sw4: {type: switch, address: 192.0.2.4, disabled: true}
`))
	if err != nil {
		t.Fatal(err)
	}

	var called []string

	kinds := []action.Kind{{Resolve: fixedFamily(famX), Kind: config.KindSwitch, Families: []string{famX}}}
	specs := []*action.Spec{
		new(functions).backupSpec(),
		uniform.BackupSpec(config.KindSwitch, []string{famX}, "", func(_ context.Context, req *action.Request) error {
			called = append(called, req.Name)
			if req.Name == "sw1" {
				return errFixture
			}

			req.Printf("saved %s", req.Name)

			return nil
		}),
	}
	inv := &action.Invocation{
		Config: cfg, Out: nil, Progress: nil, Access: nil, Device: "", Function: "backup", Limit: config.LevelBackup,
		Args: testArgs(map[string]any{paramParallel: 1, paramTag: []string{"rack"}}),
	}

	output, err := invokeIn(t.Context(), t, kinds, specs, inv)
	if !errors.Is(err, errUndone) || strings.Join(called, ",") != "sw1,sw3" {
		t.Fatalf("called %v, error %v, output %s", called, err, output)
	}

	matchLines(t, output, []string{
		"^saved sw3$",
		"^2 devices: 1 backed up, 1 failed, 0 without a backup function$",
		"^  sw1: .+$",
		"^  disabled: sw2$",
	})

	inv.Args = testArgs(map[string]any{paramDevices: []string{"sw2"}})

	output, err = invokeIn(t.Context(), t, kinds, specs, inv)
	if err != nil || len(called) != 2 || !strings.Contains(output, "disabled: sw2") {
		t.Fatalf("disabled selection: called %v, error %v, output %s", called, err, output)
	}
}
