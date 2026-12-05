package network

import (
	"bytes"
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

// eachSpecs stand for the functions of the families: the switch clock is a minute ahead and takes the time,
// the UPS clock is on time, the switch backs up and the UPS backup fails.
func eachSpecs() []*action.Spec {
	clockAt := func(drift time.Duration) uniform.Run {
		return func(_ context.Context, req *action.Request) error {
			now := time.Now()
			uniform.PrintClock(req, &uniform.Reading{
				Before: now, After: now,
				Answer: uniform.Answer{Time: now.Add(drift), Shown: "", Note: "", Zoned: true},
			})

			return nil
		}
	}

	return []*action.Spec{
		uniform.ClockSpec(config.KindSwitch, []string{famX}, "", clockAt(time.Minute)),
		uniform.ClockSpec(config.KindUPS, []string{apcNMC}, "", clockAt(0)),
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

	cfg, err := config.Parse([]byte(fleetConfig))
	if err != nil {
		t.Fatal(err)
	}

	functions := &functions{connect: nil, probe: nil, arp: "", vendorFiles: nil}

	catalog, err := action.NewCatalog([]action.Kind{
		{Resolve: fixedFamily(famX), Kind: config.KindSwitch, Families: []string{famX}},
		{Resolve: fixedFamily(apcNMC), Kind: config.KindUPS, Families: []string{apcNMC}},
		{Resolve: nil, Kind: config.KindBMC, Families: []string{testBMCFamily}},
	}, append(functions.specs(), eachSpecs()...))
	if err != nil {
		t.Fatal(err)
	}

	values := action.NewArgs()
	for name, value := range args {
		values.Set(name, value)
	}

	var out bytes.Buffer

	err = catalog.Run(t.Context(), &action.Invocation{
		Config: cfg, Out: &out, Args: values, Device: "", Function: function, Limit: limit, Progress: nil,
		Access: func(device *config.Device) config.Level {
			if device.Address == testBMCAddress {
				return config.LevelNone
			}

			return limit
		},
	})

	return out.String(), err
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

	output, err := runEachFunction(t, "clock", config.LevelRead, map[string]any{"max_drift": "30"})
	if err != nil {
		t.Fatal(err)
	}

	matchLines(t, output, []string{
		`^DEVICE +TYPE +DRIFT +STATE$`,
		`^sw-a +switch +\+1m0s +BEYOND 30s$`,
		`^ups-[ab] +ups +\+0s +ok$`,
		`^ups-[ab] +ups +\+0s +ok$`,
		`^bmc-a +bmc +- +failed: .*needs a family$`,
		`^4 devices: 1 beyond 30s, 1 without a reading$`,
	})

	_, err = runEachFunction(t, "clock", config.LevelRead, map[string]any{"max_drift": "soon"})
	if !errors.Is(err, action.ErrArguments) {
		t.Fatalf("clock with max_drift soon error = %v; want ErrArguments", err)
	}
}

func TestTimeSyncCorrectsOnlyTheDevicesBeyondTheLimit(t *testing.T) {
	t.Parallel()

	output, err := runEachFunction(t, "time-sync", config.LevelWrite, nil)
	if err != nil {
		t.Fatal(err)
	}

	if !strings.HasSuffix(output, "4 devices: 1 beyond 5s, 1 without a reading\nsw-a: SNTP from this host, saved\n") {
		t.Fatalf("time-sync output:\n%s", output)
	}

	_, err = runEachFunction(t, "time-sync", config.LevelRead, nil)
	if !errors.Is(err, action.ErrDenied) {
		t.Fatalf("time-sync with read access error = %v; want ErrDenied", err)
	}
}

func TestBackupTakesEveryBackupAndListsTheFailures(t *testing.T) {
	t.Parallel()

	output, err := runEachFunction(t, "backup", config.LevelBackup, nil)
	if err != nil {
		t.Fatal(err)
	}

	matchLines(t, output, []string{
		`^sw-a: backup in sw-a.cfg$`,
		`^4 devices: 1 backed up, 3 failed, 0 without a backup function$`,
		`^  bmc-a: .*needs a family$`,
		`^  ups-a: fixture error$`,
		`^  ups-b: fixture error$`,
	})
}
