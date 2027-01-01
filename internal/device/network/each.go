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
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/uniform"
)

const (
	eachAtOnce = 4
	eachMost   = 8
	// timeFunction is the switch function that takes the time by SNTP from this host.
	timeFunction = "time"
	maxDrift     = 5 * time.Second
)

// errUndone ends a run over several devices that some of them did not finish, after printing which: a scheduled
// run would otherwise pass for a complete one.
var errUndone = errors.New("not done on every device")

// undone is that error when failed of the count devices asked for failed.
func undone(function string, failed, count int) error {
	if failed == 0 {
		return nil
	}

	return fmt.Errorf("%s: %w: %d of %d failed", function, errUndone, failed, count)
}

// errNotStarted is the outcome of a device whose turn did not come before the run ended.
var errNotStarted = errors.New("not started: the run ended before its turn")

// outcome is what the run of a function on one device wrote, and how it ended.
type outcome struct {
	err    error
	output string
}

// runEach runs function on every member, up to workers at once, with the access of the caller on each.
func runEach(
	ctx context.Context, req *action.Request, members []member, workers int, function string, args action.Args,
) []outcome {
	outcomes := slices.Repeat([]outcome{{err: errNotStarted, output: ""}}, len(members))

	var finished atomic.Int64

	forEach(ctx, len(members), workers, func(index int) {
		var out bytes.Buffer

		err := req.Call(ctx, members[index].name, function, args, &out)
		outcomes[index] = outcome{err: err, output: out.String()}

		req.Statusf("%s: %d of %d devices", function, finished.Add(1), len(members))
	})

	return outcomes
}

// eachParallel takes few devices at once: each run logs in.
func eachParallel() parallel { return parallel{fallback: eachAtOnce, most: eachMost} }

func eachParams(what string) []action.Param {
	return append(deviceSelection(), eachParallel().param("Devices "+what))
}

func (f *functions) backupSpec() *action.Spec {
	backup := spec("backup", "Take the backup of every device asked for, as the backup function of each "+
		"does, into the backups directory, and list the devices whose backup failed or whose family has "+
		"none. Disabled devices are listed and skipped. A failed backup fails the run after the others are saved.",
		f.backup, eachParams("backed up")...)
	backup.Level = config.LevelBackup

	return backup
}

func (*functions) backup(ctx context.Context, req *action.Request) error {
	workers, err := eachParallel().workers(req)
	if err != nil {
		return err
	}

	members, disabled, err := selectedMembers(req)
	if err != nil {
		return err
	}

	outcomes := runEach(ctx, req, members, workers, uniform.Backup, action.NewArgs())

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

	if len(disabled) > 0 {
		req.Printf("  disabled: %s", strings.Join(disabled, ", "))
	}

	if ctx.Err() != nil {
		return fmt.Errorf("backup: %w", ctx.Err())
	}

	return undone("backup", len(failed), len(members))
}

func (f *functions) clockSpec() *action.Spec {
	return spec("clock", "Read the clock of every device asked for, as the clock function of each does, "+
		"read only, and list them by their drift from this host's, those beyond max_drift first: the devices "+
		"whose time synchronization fails, before their logs are compared. The RULE column tells whether the "+
		"time zone and summer time are the Central European ones the time function sets (ok), are not "+
		"(wrong), were not read this time (unread), or are none the family reads (-); a clock on time does "+
		"not show a wrong summer time until it starts or ends.", f.clock,
		append(eachParams("asked"), driftParam())...)
}

func driftParam() action.Param {
	return param(paramMaxDrift, action.String, false, "Drift that counts as wrong, such as 5s or 2m; a bare "+
		"number is seconds (default 5s).")
}

func (f *functions) timeSyncSpec() *action.Spec {
	sync := spec("time-sync", "Read the clock of every device asked for and, on those beyond max_drift or "+
		"whose time zone or summer time are not the Central European ones (RULE wrong in clock), run "+
		"their time function: switches take the time by SNTP from the address they reach this host by, in "+
		"Central European time, and save the startup configuration; Dahua and Reolink cameras take it by NTP "+
		"the same way and get their clock set at once. Devices whose family has no time function are listed. "+
		"A switch may take a few minutes to correct its clock: read it again with clock. The run fails, after "+
		"the others are corrected, when a clock or its time zone was not read or a time function failed.",
		f.timeSync, append(eachParams("asked"), driftParam())...)
	sync.Level = config.LevelWrite

	return sync
}

// reading is the drift of one device, or why there is none, and how its time zone and summer time compare with
// Central European time: ruleOK, ruleWrong, ruleUnread, or missing where its family does not read them.
type reading struct {
	err   error
	item  member
	rule  string
	drift time.Duration
}

// RULE values of the clock table, and the parameter of the drift that counts as wrong.
const (
	ruleOK        = "ok"
	ruleWrong     = "wrong"
	ruleUnread    = "unread"
	paramMaxDrift = "max_drift"
)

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

	wrong, unread, failed := toCorrect(readings, limit)
	if len(wrong) == 0 {
		req.Printf("no device beyond %s or with a wrong time zone or summer time: nothing to correct", limit)

		return undone("time-sync", failed, len(readings))
	}

	workers, _ := eachParallel().workers(req) //nolint:errcheck // readClocks checked it.

	for index, result := range runEach(ctx, req, wrong, workers, timeFunction, action.NewArgs()) {
		switch {
		case errors.Is(result.err, action.ErrUnsupported):
			req.Printf("%s: no time function for its family; set its time by hand", wrong[index].name)
		case result.err != nil:
			if !unread[index] {
				failed++
			}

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

	return undone("time-sync", failed, len(readings))
}

// A clock beyond the limit still needs correction when its rule was unread. Count that device
// only once if setting the time also fails.
func toCorrect(readings []reading, limit time.Duration) ([]member, []bool, int) {
	wrong := []member{}
	unread := []bool{}
	failed := 0

	for _, item := range readings {
		if errors.Is(item.err, action.ErrUnsupported) {
			continue
		}

		if item.err != nil || item.rule == ruleUnread {
			failed++
		}

		if item.err == nil && (item.drift.Abs() > limit || item.rule == ruleWrong) {
			wrong = append(wrong, item.item)
			unread = append(unread, item.rule == ruleUnread)
		}
	}

	return wrong, unread, failed
}

// readClocks reads the drift of every device asked for, sorted by how far it is, failures last.
func readClocks(ctx context.Context, req *action.Request) ([]reading, time.Duration, error) {
	limit, err := driftLimit(req.Args.String(paramMaxDrift))
	if err != nil {
		return nil, 0, err
	}

	members, workers, err := eachParallel().members(req)
	if err != nil {
		return nil, 0, err
	}

	outcomes := runEach(ctx, req, members, workers, uniform.Clock, action.NewArgs())
	if ctx.Err() != nil {
		return nil, 0, fmt.Errorf("clock: %w", ctx.Err())
	}

	readings := make([]reading, len(members))

	for index, item := range members {
		readings[index] = reading{err: outcomes[index].err, item: item, rule: ruleOf(outcomes[index].output), drift: 0}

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

// ruleOf is the RULE of a clock output: ruleOK, ruleWrong, ruleUnread, or missing where the family does not read
// it.
func ruleOf(output string) string {
	differs, known := uniform.RuleDiffers(output)

	switch {
	case uniform.RuleUnread(output):
		return ruleUnread
	case !known:
		return noValue
	case differs:
		return ruleWrong
	default:
		return ruleOK
	}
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
	beyond, failed, wrongRule := 0, 0, 0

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
			drift, state = uniform.Signed(item.drift), "BEYOND "+limit.String()
			beyond++
		default:
			drift = uniform.Signed(item.drift)
		}

		if item.rule == ruleWrong {
			wrongRule++
		}

		rows = append(rows, []string{item.item.name, string(item.item.device.Type), drift, item.rule, state})
	}

	err := uniform.PrintTable(req, append([][]string{{headDevice, headType, "DRIFT", "RULE", headState}}, rows...))
	if err != nil {
		return err
	}

	req.Printf("%d devices: %d beyond %s, %d without a reading, %d with a wrong time zone or summer time",
		len(readings), beyond, limit, failed, wrongRule)

	return nil
}
