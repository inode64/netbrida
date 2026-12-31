package monitor

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/uniform"
	historydb "github.com/inode64/netbrida/internal/history"
)

// events runs monitor-events with args, as the command line would, and returns its output.
func (m *monitorTest) events(args map[string]any) (string, error) {
	m.t.Helper()

	raw, err := json.Marshal(args)
	if err != nil {
		m.t.Fatal(err)
	}

	spec := (&history{now: time.Now}).spec()

	given, err := action.DecodeJSON(spec.Params, raw)
	if err != nil {
		m.t.Fatal(err)
	}

	var out bytes.Buffer

	err = m.daemon.catalog.Run(m.t.Context(), &action.Invocation{
		Config: m.daemon.cfg, Out: &out, Progress: nil, Access: nil, Args: given, Device: "",
		Function: spec.Name, Limit: config.LevelRead,
	})

	return out.String(), err
}

func (m *monitorTest) eventsJSON(args map[string]any) *view {
	m.t.Helper()

	args[paramJSON] = true

	output, err := m.events(args)
	if err != nil {
		m.t.Fatalf("monitor-events %v = %v", args, err)
	}

	shown := new(view)

	err = json.Unmarshal([]byte(output), shown)
	if err != nil {
		m.t.Fatalf("monitor-events %v printed %q: %v", args, output, err)
	}

	return shown
}

// types lists the type and audit of each event.
func types(events []event) []string {
	list := make([]string, 0, len(events))
	for _, item := range events {
		list = append(list, item.Type+" "+item.Audit)
	}

	return list
}

// historyTest has run a cycle where arp-watch failed, arp-audit found an alert and loop-audit a warning.
func historyTest(t *testing.T) *monitorTest {
	t.Helper()

	test := newMonitorTest(t, monitorConfig)
	test.report(auditARPAudit, nil, problemFinding(config.SeverityAlert, problemClaim))
	test.report(auditLoopAudit, []string{"sw-b"}, problemFinding(config.SeverityWarning, problemTopology))
	test.audits.errs[auditARPWatch] = errSwitches
	test.cycle()

	return test
}

func TestMonitorEventsShowsTheHistoryNewestFirst(t *testing.T) {
	t.Parallel()

	test := historyTest(t)

	output, err := test.events(map[string]any{})
	if err != nil {
		t.Fatal(err)
	}

	for _, want := range []string{
		"arp-watch     2026-01-05", "failed 1 time in a row: no switch answered",
		"loop-audit    2026-01-05", "0 alerts, 1 warning; no answer from sw-b", "poison-audit  2026-01-05",
		"alert     arp-audit   gateway-claimed  -     2026-01-05", "warning   loop-audit  topology",
		"opened  loop-audit  warning   topology", "failed  arp-watch   -         -",
	} {
		if !strings.Contains(output, want) {
			t.Errorf("output lacks %q:\n%s", want, output)
		}
	}

	shown := test.eventsJSON(map[string]any{})
	if got := types(shown.Events); strings.Join(got, ",") != "opened loop-audit,opened arp-audit,failed arp-watch" ||
		len(shown.Open) != 2 || shown.Open[0].Audit != auditARPAudit || shown.Late || shown.EverySeconds != 300 {
		t.Errorf("view = events %q, open %+v, late %t", got, shown.Open, shown.Late)
	}
}

func TestMonitorEventsFiltersTheHistory(t *testing.T) {
	t.Parallel()

	test := historyTest(t)

	// Filters: an audit, a severity, a limit and the open problems alone.
	for _, check := range []struct {
		args       map[string]any
		events     string
		open, runs int
	}{
		{map[string]any{paramAudit: auditLoopAudit}, "opened loop-audit", 1, 1},
		{map[string]any{paramSeverity: config.SeverityAlert}, "opened arp-audit,failed arp-watch", 1, 4},
		{map[string]any{paramLimit: 1}, "opened loop-audit", 2, 4},
		{map[string]any{paramOpen: true}, "", 2, 4},
	} {
		shown := test.eventsJSON(check.args)
		if got := strings.Join(types(shown.Events), ","); got != check.events || len(shown.Open) != check.open ||
			len(shown.Runs) != check.runs {
			t.Errorf("%v: events %q, open %d, runs %d", check.args, got, len(shown.Open), len(shown.Runs))
		}
	}

	if shown := test.eventsJSON(map[string]any{paramLimit: 2}); len(shown.Notes) != 1 ||
		shown.Notes[0] != "1 older event left out by limit" {
		t.Errorf("notes with a limit = %q", shown.Notes)
	}

	// An hour later the events of the first cycle are older than since.
	test.clock = test.clock.Add(time.Hour)

	if shown := test.eventsJSON(map[string]any{paramSince: "30m"}); len(shown.Events) != 0 {
		t.Errorf("events of 30m = %q", types(shown.Events))
	}
}

func TestMonitorEventsStrictTellsWhatNeedsALook(t *testing.T) {
	t.Parallel()

	test := newMonitorTest(t, monitorConfig)

	_, err := test.events(map[string]any{paramStrict: true})
	if !errors.Is(err, action.ErrFindings) || !strings.Contains(err.Error(), "the monitor has not run") {
		t.Fatalf("strict before any run = %v", err)
	}

	test.cycle()

	_, err = test.events(map[string]any{paramStrict: true})
	if err != nil {
		t.Fatalf("strict with nothing open = %v", err)
	}

	test.report(auditARPAudit, nil, problemFinding(config.SeverityWarning, problemClaim))
	test.audits.errs[auditLoopAudit] = errSwitches
	test.cycle()

	// Two periods and more without a cycle: the monitor may have stopped.
	test.clock = test.clock.Add(11 * time.Minute)

	output, err := test.events(map[string]any{paramStrict: true, paramOpen: true})
	if !errors.Is(err, action.ErrFindings) ||
		err.Error() != "problems found: 1 open problem, 1 audit failing, the monitor is late" ||
		!strings.Contains(output, "more than twice its period of 5m0s ago") {
		t.Errorf("strict = %v\n%s", err, output)
	}

	// The filters choose what counts.
	_, err = test.events(map[string]any{paramStrict: true, paramAudit: auditARPWatch})
	if err == nil || err.Error() != "problems found: the monitor is late" {
		t.Errorf("strict on arp-watch = %v", err)
	}
}

func TestMonitorEventsRefusesWrongArguments(t *testing.T) {
	t.Parallel()

	test := newMonitorTest(t, monitorConfig)

	for _, args := range []map[string]any{
		{paramAudit: "bogus"},
		{paramSeverity: "info"},
		{paramSince: "10s"},
		{paramSince: "soon"},
		{paramLimit: 0},
		{paramLimit: 501},
	} {
		_, err := test.events(args)
		if !errors.Is(err, action.ErrArguments) {
			t.Errorf("monitor-events %v = %v; want ErrArguments", args, err)
		}
	}
}

// An MCP client that may not read a switch asks what the monitor, which reads them all, and the history keep.
func TestWhatTheMonitorKeepsDoesNotNameASwitchTheCallerMayNotRead(t *testing.T) {
	t.Parallel()

	const hidden, year = "hidden-sw", "8760h"

	test := newMonitorTest(t, "global:\n  user: admin\n  mcp: {access: read}\ndevices:\n"+
		"  "+hidden+": {address: 192.0.2.9, type: switch, mcp: {access: none}}\n"+
		"  "+hidden+"2: {address: 192.0.2.10, type: switch}\n")
	open := finding{
		At: test.clock, Severity: config.SeverityAlert, Kind: "reflection", IP: "", MAC: "", Previous: hidden + " 5",
		Interface: "", Where: hidden + " port 3", Detail: "as on " + hidden + "2, not " + hidden + ".",
		Problem: "reflection|" + hidden + " port 3",
	}

	test.report(auditLoopAudit, []string{hidden}, open)
	test.email.fail = fmt.Errorf("%w: %s", ErrNotDelivered, hidden)
	test.cycle()

	err := historydb.Keep(t.Context(), test.daemon.cfg, auditLoopAudit, []finding{open}, test.clock)
	if err != nil {
		t.Fatal(err)
	}

	for name, args := range map[string]map[string]any{
		"monitor-events": {paramSince: year}, "history": {paramSince: year},
		"history of events": {paramSince: year, "events": true},
	} {
		for _, asJSON := range []bool{false, true} {
			given := action.NewArgs()
			given.Set(paramJSON, asJSON)

			for param, value := range args {
				given.Set(param, value)
			}

			var out bytes.Buffer

			err = test.daemon.catalog.Run(t.Context(), &action.Invocation{
				Config: test.daemon.cfg, Out: &out, Progress: nil, Access: test.daemon.cfg.Access, Args: given,
				Device: "", Function: strings.TrimSuffix(name, " of events"), Limit: config.LevelRead,
			})
			if err != nil {
				t.Fatal(err)
			}

			if shown := out.String(); strings.Contains(strings.ReplaceAll(shown, hidden+"2", ""), hidden) ||
				!strings.Contains(shown, hidden+"2") || !strings.Contains(shown, "you may not read) port 3") {
				t.Errorf("%s, JSON %t:\n%s", name, asJSON, shown)
			}
		}
	}
}

// management-audit gives its findings no time, and canary-audit that of the start of the problem.
func TestResolvedNoticeTellsWhenTheProblemWasLastSeen(t *testing.T) {
	t.Parallel()

	for name, started := range map[string]func(test *monitorTest) time.Time{
		"without a time": func(*monitorTest) time.Time { return time.Time{} },
		"of the start":   func(test *monitorTest) time.Time { return test.clock },
	} {
		test := newMonitorTest(t, monitorConfig)

		test.report(auditLoopAudit, nil, finding{
			At: started(test), Severity: config.SeverityAlert, Kind: "canary", IP: "192.0.2.1", MAC: "", Previous: "",
			Interface: "", Where: "", Detail: "connected", Problem: "canary|192.0.2.1",
		})

		for range 5 {
			test.cycle()
		}

		seen := test.daemon.state.Open[0].LastSeen

		test.report(auditLoopAudit, nil)

		for range 3 {
			test.cycle()
		}

		notice := test.slack.sent[len(test.slack.sent)-1].Body
		if want := "last seen " + uniform.LocalTime(seen) + ")"; !strings.Contains(notice, want) {
			t.Errorf("a finding %s: resolved notice %q; want %q", name, notice, want)
		}
	}
}

// The filter by place must not tell which names are in the entries it finds.
func TestTheHistoryDoesNotConfirmANameTheCallerMayNotRead(t *testing.T) {
	t.Parallel()

	const hidden, open = "hidden-sw", "open-sw"

	test := newMonitorTest(t, "global:\n  user: admin\n  mcp: {access: read}\ndevices:\n"+
		"  "+hidden+": {address: 192.0.2.9, type: switch, mcp: {access: none}}\n"+
		"  "+open+": {address: 192.0.2.10, type: switch}\n")

	kept := make([]finding, 0, 2)

	for _, name := range []string{hidden, open} {
		kept = append(kept, finding{
			At: test.clock, Severity: config.SeverityAlert, Kind: "changed", IP: "192.0.2.45", MAC: "", Previous: "",
			Interface: "", Where: name + " port 9", Detail: "", Problem: "changed|" + name,
		})
	}

	err := historydb.Keep(t.Context(), test.daemon.cfg, auditARPAudit, kept, test.clock)
	if err != nil {
		t.Fatal(err)
	}

	for where, found := range map[string]bool{hidden: false, "hidden-s": false, open: true, "port 9": true} {
		given := action.NewArgs()
		given.Set("where", where)
		given.Set(paramSince, "8760h")

		var out bytes.Buffer

		err = test.daemon.catalog.Run(t.Context(), &action.Invocation{
			Config: test.daemon.cfg, Out: &out, Progress: nil, Access: test.daemon.cfg.Access, Args: given,
			Device: "", Function: "history", Limit: config.LevelRead,
		})
		if err != nil || strings.Contains(out.String(), "192.0.2.45") != found {
			t.Errorf("history of %s = %v\n%s", where, err, out.String())
		}
	}
}
