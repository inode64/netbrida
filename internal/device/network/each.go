package network

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync/atomic"
	"text/tabwriter"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/uniform"
)

const (
	eachParallel = 4
	eachMost     = 8
	// timeFunction is the switch function that takes the time by SNTP from this host.
	timeFunction = "time"
	maxDrift     = 5 * time.Second
)

// outcome is what the run of a function on one device wrote, and how it ended.
type outcome struct {
	err    error
	output string
}

// runEach runs function on every member, up to workers at once, with the access of the caller on each.
func runEach(
	ctx context.Context, req *action.Request, members []member, workers int, function string, args action.Args,
) []outcome {
	outcomes := make([]outcome, len(members))

	var finished atomic.Int64

	forEach(ctx, len(members), workers, func(index int) {
		var out bytes.Buffer

		err := req.Call(ctx, members[index].name, function, args, &out)
		outcomes[index] = outcome{err: err, output: out.String()}

		req.Statusf("%s: %d of %d devices", function, finished.Add(1), len(members))
	})

	return outcomes
}

func eachWorkers(req *action.Request) (int, error) {
	return bounded(req, "parallel", eachParallel, eachMost)
}

func eachParams(what string) []action.Param {
	return append(selection("device", true),
		param("parallel", action.Integer, false, "Devices "+what+" at once (default 4, at most 8)."))
}

func (f *functions) backupSpec() *action.Spec {
	backup := spec("backup", "Take the backup of every device asked for, as the backup function of each "+
		"does, into the backups directory, and list the devices whose backup failed or whose family has "+
		"none.", f.backup, eachParams("backed up")...)
	backup.Level = config.LevelBackup

	return backup
}

func (*functions) backup(ctx context.Context, req *action.Request) error {
	workers, err := eachWorkers(req)
	if err != nil {
		return err
	}

	members, err := fleetMembers(req)
	if err != nil {
		return err
	}

	outcomes := runEach(ctx, req, members, workers, uniform.Backup, action.NewArgs())
	if ctx.Err() != nil {
		return fmt.Errorf("backup: %w", ctx.Err())
	}

	var failed, without []string

	for index, item := range members {
		result := outcomes[index]

		switch {
		case errors.Is(result.err, action.ErrUnsupported):
			without = append(without, item.name)
		case result.err != nil:
			failed = append(failed, item.name+": "+result.err.Error())
		default:
			_, err = req.Write([]byte(result.output))
			if err != nil {
				return err
			}
		}
	}

	req.Printf("%d devices: %d backed up, %d failed, %d without a backup function", len(members),
		len(members)-len(failed)-len(without), len(failed), len(without))

	for _, line := range failed {
		req.Printf("  %s", line)
	}

	if len(without) > 0 {
		req.Printf("  no backup function: %s", strings.Join(without, ", "))
	}

	return nil
}

func (f *functions) clockSpec() *action.Spec {
	return spec("clock", "Read the clock of every device asked for, as the clock function of each does, "+
		"read only, and list them by their drift from this host's, those beyond max_drift first: the devices "+
		"whose time synchronization fails, before their logs are compared.", f.clock,
		append(eachParams("asked"), driftParam())...)
}

func driftParam() action.Param {
	return param("max_drift", action.String, false, "Drift that counts as wrong, such as 5s or 2m; a bare "+
		"number is seconds (default 5s).")
}

func (f *functions) timeSyncSpec() *action.Spec {
	sync := spec("time-sync", "Read the clock of every device asked for and, on those beyond max_drift, run "+
		"their time function: switches take the time by SNTP from the address they reach this host by, in "+
		"Central European time, and save the startup configuration. Devices whose family has no time "+
		"function are listed. A switch may take a few minutes to correct its clock: read it again with clock.",
		f.timeSync, append(eachParams("asked"), driftParam())...)
	sync.Level = config.LevelWrite

	return sync
}

// reading is the drift of one device, or why there is none.
type reading struct {
	err   error
	item  member
	drift time.Duration
}

func (*functions) clock(ctx context.Context, req *action.Request) error {
	readings, limit, err := readClocks(ctx, req)
	if err != nil {
		return err
	}

	return printClocks(req, readings, limit)
}

func (*functions) timeSync(ctx context.Context, req *action.Request) error {
	readings, limit, err := readClocks(ctx, req)
	if err != nil {
		return err
	}

	err = printClocks(req, readings, limit)
	if err != nil {
		return err
	}

	var wrong []member

	for _, item := range readings {
		if item.err == nil && item.drift.Abs() > limit {
			wrong = append(wrong, item.item)
		}
	}

	if len(wrong) == 0 {
		req.Printf("no device beyond %s: nothing to correct", limit)

		return nil
	}

	workers, _ := eachWorkers(req) //nolint:errcheck // readClocks checked it.

	for index, result := range runEach(ctx, req, wrong, workers, timeFunction, action.NewArgs()) {
		switch {
		case errors.Is(result.err, action.ErrUnsupported):
			req.Printf("%s: no time function for its family; set its clock by hand", wrong[index].name)
		case result.err != nil:
			req.Printf("%s: time failed: %v", wrong[index].name, result.err)
		default:
			_, err = req.Write([]byte(result.output))
			if err != nil {
				return err
			}
		}
	}

	if ctx.Err() != nil {
		return fmt.Errorf("time-sync: %w", ctx.Err())
	}

	return nil
}

// readClocks reads the drift of every device asked for, sorted by how far it is, failures last.
func readClocks(ctx context.Context, req *action.Request) ([]reading, time.Duration, error) {
	limit, err := driftLimit(req.Args.String("max_drift"))
	if err != nil {
		return nil, 0, err
	}

	workers, err := eachWorkers(req)
	if err != nil {
		return nil, 0, err
	}

	members, err := fleetMembers(req)
	if err != nil {
		return nil, 0, err
	}

	outcomes := runEach(ctx, req, members, workers, uniform.Clock, action.NewArgs())
	if ctx.Err() != nil {
		return nil, 0, fmt.Errorf("clock: %w", ctx.Err())
	}

	readings := make([]reading, len(members))

	for index, item := range members {
		readings[index] = reading{err: outcomes[index].err, item: item, drift: 0}

		if readings[index].err == nil {
			readings[index].drift, readings[index].err = uniform.Drift(outcomes[index].output)
		}
	}

	slices.SortStableFunc(readings, func(left, right reading) int {
		if (left.err == nil) != (right.err == nil) {
			if left.err == nil {
				return -1
			}

			return 1
		}

		return cmp.Compare(right.drift.Abs(), left.drift.Abs())
	})

	return readings, limit, nil
}

// driftLimit reads max_drift: a duration, or a bare number of seconds.
func driftLimit(value string) (time.Duration, error) {
	if value == "" {
		return maxDrift, nil
	}

	limit, err := time.ParseDuration(value)
	if err != nil {
		limit, err = time.ParseDuration(value + "s")
	}

	if err != nil || limit < 0 {
		return 0, fmt.Errorf("%w: max_drift %q is not a duration such as 5s or 2m", action.ErrArguments, value)
	}

	return limit, nil
}

func printClocks(req *action.Request, readings []reading, limit time.Duration) error {
	rows := make([][]string, 0, len(readings))
	beyond, failed := 0, 0

	for _, item := range readings {
		drift, state := "-", "ok"

		switch {
		case errors.Is(item.err, action.ErrUnsupported):
			state = "no clock function"
			failed++
		case item.err != nil:
			state = "failed: " + item.err.Error()
			failed++
		case item.drift.Abs() > limit:
			drift, state = signedDrift(item.drift), "BEYOND "+limit.String()
			beyond++
		default:
			drift = signedDrift(item.drift)
		}

		rows = append(rows, []string{item.item.name, string(item.item.device.Type), drift, state})
	}

	err := printTable(req, append([][]string{{headDevice, headType, "DRIFT", "STATE"}}, rows...))
	if err != nil {
		return err
	}

	req.Printf("%d devices: %d beyond %s, %d without a reading", len(readings), beyond, limit, failed)

	return nil
}

// printTable writes rows, the header first, as aligned columns without trailing spaces.
func printTable(req *action.Request, rows [][]string) error {
	var text bytes.Buffer

	writer := tabwriter.NewWriter(&text, 0, 0, 2, ' ', 0) //nolint:mnd // Two spaces between columns.

	for _, row := range rows {
		_, err := fmt.Fprintln(writer, strings.Join(row, "\t"))
		if err != nil {
			return fmt.Errorf("format table: %w", err)
		}
	}

	err := writer.Flush()
	if err != nil {
		return fmt.Errorf("format table: %w", err)
	}

	for line := range strings.Lines(text.String()) {
		req.Printf("%s", strings.TrimRight(line, " \n"))
	}

	return nil
}

// signedDrift shows a drift with its sign: + when the device is ahead of this host.
func signedDrift(drift time.Duration) string {
	if drift < 0 {
		return "-" + (-drift).String()
	}

	return "+" + drift.String()
}
