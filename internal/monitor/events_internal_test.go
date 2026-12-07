package monitor

import (
	"bytes"
	"encoding/json"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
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
