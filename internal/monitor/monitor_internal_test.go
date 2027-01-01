package monitor

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	historydb "github.com/inode64/netbrida/internal/history"
	"github.com/inode64/netbrida/internal/notify"
)

// Problems the fake audits report, and a webhook of the documentation range that errors must not quote.
const (
	problemClaim    = "gateway-claimed|192.0.2.1|00:00:5e:00:53:ee"
	problemTopology = "topology|sw-a"
	testWebhook     = "https://hooks.example.net/services/T000/B000/fixture-token"
	monitorConfig   = "global:\n  user: admin\n"
)

var (
	errSwitches = errors.New("no switch answered")
	errOffline  = errors.New("connection refused by " + testWebhook)
)

// fakeAudits stands for the LAN audits: a run of each writes the report the test set for it, or fails.
type fakeAudits struct {
	reports map[string]*report
	errs    map[string]error
	args    map[string]action.Args
	// during runs inside an audit, as a signal would arrive.
	during func()
}

func (f *fakeAudits) spec(name string) *action.Spec {
	params := make([]action.Param, 0, 9)

	for _, param := range []string{
		"json", "strict", "warnings", "stations", "ports", "recent", "interval",
		"duration",
	} {
		kind := action.String
		if param == "json" || param == "strict" || param == "warnings" || param == "stations" || param == "ports" {
			kind = action.Boolean
		}

		params = append(params, action.Param{Name: param, Description: param, Type: kind, Required: false})
	}

	params = append(params, action.Param{Name: "storm", Description: "storm", Type: action.Integer, Required: false})

	return &action.Spec{
		Run: func(_ context.Context, req *action.Request) error {
			f.args[name] = req.Args
			f.during()

			err := f.errs[name]
			if err != nil {
				return err
			}

			found := f.reports[name]
			if found == nil {
				found = &report{Notes: []string{}, Findings: []finding{}, Unanswered: nil, Unchecked: nil}
			}

			data, err := json.Marshal(found)
			if err != nil {
				return fmt.Errorf("encode: %w", err)
			}

			_, err = req.Write(data)

			return err
		},
		Change: nil, Kind: config.KindNetwork, Name: name, Summary: name, Families: nil, Params: params,
		Level: config.LevelRead,
	}
}

// fakeSender keeps what it is sent, or fails with fail.
type fakeSender struct {
	fail error
	name string
	sent []*notify.Message
}

func (s *fakeSender) Name() string { return s.name }

func (s *fakeSender) Send(_ context.Context, message *notify.Message) error {
	if s.fail != nil {
		return s.fail
	}

	s.sent = append(s.sent, message)

	return nil
}

// monitorTest runs cycles of a daemon over fake audits and channels, at a time it sets.
type monitorTest struct {
	t      *testing.T
	daemon *daemon
	audits *fakeAudits
	slack  *fakeSender
	email  *fakeSender
	plan   *plan
	log    *bytes.Buffer
	clock  time.Time
}

func newMonitorTest(t *testing.T, configText string) *monitorTest {
	t.Helper()

	cfg, err := config.Parse([]byte(configText))
	if err != nil {
		t.Fatal(err)
	}

	cfg.Global.State = t.TempDir()
	fake := &fakeAudits{
		reports: map[string]*report{}, errs: map[string]error{}, args: map[string]action.Args{}, during: func() {},
	}

	test := &monitorTest{
		t: t, daemon: nil, audits: fake, slack: &fakeSender{fail: nil, name: "slack", sent: nil},
		email: &fakeSender{fail: nil, name: "email", sent: nil}, plan: nil, log: &bytes.Buffer{},
		clock: time.Date(2026, 1, 5, 10, 0, 0, 0, time.UTC),
	}

	catalog, err := action.NewCatalog(nil, []*action.Spec{
		fake.spec(auditARPWatch), fake.spec(auditARPAudit), fake.spec(auditLoopAudit), fake.spec(auditPoisonAudit),
		fake.spec(auditRogueAudit), fake.spec(auditManagementAudit), fake.spec(auditCanaryAudit), fake.spec(auditUniFi),
		(&history{now: func() time.Time { return test.clock }}).spec(), historydb.Spec(),
	})
	if err != nil {
		t.Fatal(err)
	}

	test.daemon = newDaemon(cfg, catalog, slog.New(slog.NewTextHandler(test.log, nil)))
	test.daemon.now = func() time.Time { return test.clock }
	test.daemon.wait = func(_ context.Context, pause time.Duration) error {
		test.clock = test.clock.Add(pause)

		return nil
	}
	test.daemon.senders = func(*config.Monitor) ([]sender, error) { return []sender{test.slack, test.email}, nil }
	test.daemon.state = newState()

	test.plan, err = test.daemon.plan(cfg)
	if err != nil {
		t.Fatal(err)
	}

	return test
}

// cycle runs every audit once, five minutes after the previous cycle.
func (m *monitorTest) cycle() {
	m.t.Helper()

	m.clock = m.clock.Add(5 * time.Minute)

	err := m.daemon.cycle(m.t.Context(), m.plan)
	if err != nil {
		m.t.Fatal(err)
	}
}

// report sets what an audit finds from now on.
func (m *monitorTest) report(audit string, unanswered []string, found ...finding) {
	m.audits.reports[audit] = &report{
		Notes: []string{}, Findings: found, Unanswered: unanswered, Unchecked: nil,
	}
}

// subjects lists the subjects a channel was sent.
func subjects(channel *fakeSender) []string {
	list := make([]string, 0, len(channel.sent))
	for _, message := range channel.sent {
		list = append(list, message.Subject)
	}

	return list
}

func problemFinding(severity, problem string) finding {
	kind, _, _ := strings.Cut(problem, "|")

	return finding{
		At: time.Date(2026, 1, 5, 10, 0, 0, 0, time.UTC), Severity: severity, Kind: kind, IP: "", MAC: "",
		Previous: "", Interface: "", Where: "", Detail: "detail of " + kind, Problem: problem,
	}
}

func (m *monitorTest) wantSubjects(channel *fakeSender, want ...string) {
	m.t.Helper()

	got := subjects(channel)
	if len(got) != len(want) {
		m.t.Fatalf("%s subjects = %q; want %d ending in %q", channel.name, got, len(want), want)
	}

	for index, ending := range want {
		if !strings.HasSuffix(got[index], ": "+ending) {
			m.t.Fatalf("%s subject %d = %q; want it to end in %q", channel.name, index, got[index], ending)
		}
	}
}

func TestMonitorNotifiesAProblemOnceAndItsEndAfterCleanRuns(t *testing.T) {
	t.Parallel()

	test := newMonitorTest(t, monitorConfig)
	test.report(auditARPAudit, nil, problemFinding(config.SeverityAlert, problemClaim),
		problemFinding("info", "new|192.0.2.70|00:00:5e:00:53:70"))

	test.cycle()
	test.cycle()
	test.wantSubjects(test.slack, "1 new alert")

	body := test.slack.sent[0].Body
	if !strings.Contains(body, "NEW alert arp-audit gateway-claimed: detail of gateway-claimed") ||
		!strings.Contains(body, "monitor-events") {
		t.Errorf("body = %q", body)
	}

	// Two runs without it leave it open; the third resolves it.
	test.report(auditARPAudit, nil)
	test.cycle()
	test.cycle()

	if len(test.daemon.state.Open) != 1 || len(test.slack.sent) != 1 {
		t.Fatalf("after two clean runs: open %d, sent %q", len(test.daemon.state.Open), subjects(test.slack))
	}

	test.cycle()
	test.wantSubjects(test.slack, "1 new alert", "1 resolved")
	test.wantSubjects(test.email, "1 new alert", "1 resolved")

	if len(test.daemon.state.Open) != 0 {
		t.Errorf("open = %d after the third clean run", len(test.daemon.state.Open))
	}
}

func TestMonitorKeepsProblemsOpenWhileASwitchDoesNotAnswer(t *testing.T) {
	t.Parallel()

	test := newMonitorTest(t, monitorConfig)
	test.report(auditLoopAudit, nil, problemFinding(config.SeverityAlert, problemTopology))
	test.cycle()

	test.report(auditLoopAudit, []string{"sw-a"})

	for range 5 {
		test.cycle()
	}

	if len(test.daemon.state.Open) != 1 || len(test.slack.sent) != 1 {
		t.Fatalf("open %d, sent %q; a switch that did not answer proves nothing over",
			len(test.daemon.state.Open), subjects(test.slack))
	}
}

func TestMonitorKeepsOpenTheKindsOfProblemsARunCouldNotCheck(t *testing.T) {
	t.Parallel()

	test := newMonitorTest(t, monitorConfig)
	offline := problemFinding(config.SeverityAlert, "host-offline|192.0.2.50|00:00:5e:00:53:01")
	test.report(auditARPAudit, nil, problemFinding(config.SeverityAlert, problemClaim), offline)
	test.cycle()

	test.audits.reports[auditARPAudit] = &report{
		Notes: []string{}, Findings: []finding{}, Unanswered: nil, Unchecked: []string{offline.Kind},
	}

	for range 5 {
		test.cycle()
	}

	// Asking the hosts by ARP failed, which says nothing of them; the gateway was checked.
	if open := test.daemon.state.Open; len(open) != 1 || open[0].Problem != offline.Problem {
		t.Fatalf("open %d, sent %q; want only the host still offline", len(open), subjects(test.slack))
	}

	test.wantSubjects(test.slack, "2 new alerts", "1 resolved")

	// Its clean runs count from the first one that checked it.
	test.report(auditARPAudit, nil)

	for left := cleanRuns; left > 0; left-- {
		if len(test.daemon.state.Open) != 1 {
			t.Fatalf("resolved %d runs too soon", left)
		}

		test.cycle()
	}

	test.wantSubjects(test.slack, "2 new alerts", "1 resolved", "1 resolved")
}

func TestMonitorNotifiesWarningsOnlyWhenTheyBecomeAlerts(t *testing.T) {
	t.Parallel()

	test := newMonitorTest(t, monitorConfig)

	// A warning is kept in the history but not notified with the default threshold.
	test.report(auditLoopAudit, nil, problemFinding(config.SeverityWarning, problemTopology))
	test.cycle()

	if len(test.slack.sent) != 0 || len(test.daemon.state.Events) != 1 ||
		test.daemon.state.Events[0].Type != eventOpened {
		t.Fatalf("warning: sent %q, events %+v", subjects(test.slack), test.daemon.state.Events)
	}

	// Rising to an alert is notified; going down and up again is not.
	for _, severity := range []string{config.SeverityAlert, config.SeverityWarning, config.SeverityAlert} {
		test.report(auditLoopAudit, nil, problemFinding(severity, problemTopology))
		test.cycle()
	}

	test.wantSubjects(test.slack, "1 new alert")

	if test.daemon.state.Events[1].Type != eventEscalated {
		t.Errorf("events = %+v; want an escalation", test.daemon.state.Events)
	}
}

func TestMonitorRemindsOfAProblemThatLasts(t *testing.T) {
	t.Parallel()

	test := newMonitorTest(t, monitorConfig+"  monitor:\n    remind: 1h\n")
	test.report(auditARPAudit, nil, problemFinding(config.SeverityAlert, problemClaim))

	// 13 runs five minutes apart: the first notifies, the one an hour later reminds.
	for range 13 {
		test.cycle()
	}

	test.wantSubjects(test.slack, "1 new alert", "1 still open")

	if body := test.slack.sent[1].Body; !strings.HasPrefix(body, "STILL alert arp-audit") {
		t.Errorf("reminder = %q", body)
	}
}

func TestMonitorNotifiesAFailingAuditOnceAndItsRecovery(t *testing.T) {
	t.Parallel()

	test := newMonitorTest(t, monitorConfig)
	test.audits.errs[auditARPWatch] = errSwitches

	for range 3 {
		test.cycle()
	}

	delete(test.audits.errs, auditARPWatch)
	test.cycle()
	test.wantSubjects(test.slack, "1 audit failed", "1 audit recovered")

	if !strings.Contains(test.slack.sent[0].Body, "FAILED arp-watch: no switch answered") ||
		!strings.Contains(test.log.String(), `msg="audit failed" audit=arp-watch`) {
		t.Errorf("failure = %q\nlog: %s", test.slack.sent[0].Body, test.log)
	}
}

func TestMonitorDoesNotFollowWhatArpWatchFinds(t *testing.T) {
	t.Parallel()

	test := newMonitorTest(t, monitorConfig)
	test.report(auditARPWatch, nil, problemFinding(config.SeverityAlert, problemClaim))
	test.cycle()

	watch := test.daemon.state.Runs[auditARPWatch]
	if len(test.daemon.state.Open) != 0 || len(test.slack.sent) != 0 || watch == nil || watch.Alerts != 1 {
		t.Fatalf("arp-watch: open %d, sent %q, run %+v", len(test.daemon.state.Open), subjects(test.slack),
			test.daemon.state.Runs[auditARPWatch])
	}
}

func TestMonitorKeepsNoticesForAChannelThatFails(t *testing.T) {
	t.Parallel()

	test := newMonitorTest(t, monitorConfig+"  monitor:\n    slack:\n      webhook: "+testWebhook+"\n")
	test.slack.fail = errOffline
	test.report(auditARPAudit, nil, problemFinding(config.SeverityAlert, problemClaim))
	test.cycle()
	test.cycle()

	test.wantSubjects(test.email, "1 new alert")

	box := test.daemon.state.Channels["slack"]
	if box == nil || len(box.Pending) != 1 || box.Failures != 2 {
		t.Fatalf("slack channel = %+v", box)
	}

	undelivered := 0

	for _, item := range test.daemon.state.Events {
		if item.Type == eventUndelivered {
			undelivered++

			if strings.Contains(item.Detail, "fixture-token") || !strings.Contains(item.Detail, "<WEBHOOK>") {
				t.Errorf("undelivered detail = %q; want the webhook hidden", item.Detail)
			}
		}
	}

	if undelivered != 1 {
		t.Errorf("undelivered events = %d; want the first failure only", undelivered)
	}

	// Once it delivers again, the notice waiting goes out, once.
	test.slack.fail = nil
	test.cycle()
	test.cycle()
	test.wantSubjects(test.slack, "1 new alert")
}

// rogue-audit runs by default with a list of servers, management-audit only when listed.
func TestMonitorLooksForRogueServersWhenTheConfigurationListsThem(t *testing.T) {
	t.Parallel()

	for text, want := range map[string]string{
		monitorConfig: "arp-watch,arp-audit,loop-audit,poison-audit",
		monitorConfig + "  lan:\n    dns_servers: [192.0.2.2]\n": "arp-watch,arp-audit,loop-audit,poison-audit," +
			"rogue-audit",
		monitorConfig + "  lan:\n    dhcpv6_servers: []\n": "arp-watch,arp-audit,loop-audit,poison-audit," +
			"rogue-audit",
		monitorConfig + "  lan:\n    gateways: [192.0.2.1]\n": "arp-watch,arp-audit,loop-audit,poison-audit," +
			"rogue-audit",
		monitorConfig + "  monitor:\n    audits:\n      rogue-audit: {}\n": "rogue-audit",
		monitorConfig + "  monitor:\n    audits:\n      management-audit: {}\n      loop-audit: {}\n": "loop-audit," +
			"management-audit",
		// The canary is reported whenever it has ports, listed or not.
		monitorConfig + "  monitor:\n    canary: {ports: [23]}\n": "arp-watch,arp-audit,canary-audit,loop-audit," +
			"poison-audit",
		monitorConfig + "  monitor:\n    canary: {ports: [23]}\n    audits:\n      loop-audit: {}\n": "canary-audit," +
			"loop-audit",
	} {
		if names := newMonitorTest(t, text).plan.names(); names != want {
			t.Errorf("audits = %s; want %s\n%s", names, want, text)
		}
	}
}

func TestMonitorPlanReadsTheParametersOfEachAudit(t *testing.T) {
	t.Parallel()

	test := newMonitorTest(t, monitorConfig+`  monitor:
    audits:
      arp-watch: {}
      loop-audit: {interval: 10s, storm: 50}
`)

	if names := test.plan.names(); names != "arp-watch,loop-audit" {
		t.Fatalf("audits = %s", names)
	}

	test.cycle()

	watch, loops := test.audits.args[auditARPWatch], test.audits.args[auditLoopAudit]
	if watch.String("duration") != "4m0s" || loops.String("interval") != "10s" || loops.Int("storm") != 50 ||
		!loops.Bool("json") {
		t.Errorf("arp-watch %v, loop-audit %v", watch, loops)
	}

	// A long period stretches what depends on it.
	long, err := config.Parse([]byte(monitorConfig + "  monitor:\n    every: 1h\n"))
	if err != nil {
		t.Fatal(err)
	}

	stretched, err := test.daemon.plan(long)
	if err != nil {
		t.Fatal(err)
	}

	if watch, audit := stretched.audits[0].args, stretched.audits[1].args; watch.String("duration") != "30m0s" ||
		audit.String("recent") != "2h0m0s" {
		t.Errorf("every 1h: arp-watch %v, arp-audit %v", watch, audit)
	}

	for _, audits := range []string{
		"bogus: {}", "arp-audit: {json: true}", "arp-audit: {colour: red}", "arp-audit: {recent: 5m}",
		"loop-audit: {interval: 10}", "canary-audit: {}", "contain: {mac: '00:00:5e:00:53:66'}",
	} {
		cfg, err := config.Parse([]byte(monitorConfig + "  monitor:\n    audits:\n      " + audits + "\n"))
		if err != nil {
			t.Fatal(err)
		}

		_, err = test.daemon.plan(cfg)
		if err == nil {
			t.Errorf("plan with %s = nil; want an error", audits)
		}
	}
}

func TestMonitorRetiresTheProblemsOfAnAuditThatNoLongerRuns(t *testing.T) {
	t.Parallel()

	test := newMonitorTest(t, monitorConfig)
	test.report(auditLoopAudit, nil, problemFinding(config.SeverityAlert, problemTopology))
	test.cycle()

	cfg, err := config.Parse([]byte(monitorConfig + "  monitor:\n    audits:\n      arp-audit: {}\n"))
	if err != nil {
		t.Fatal(err)
	}

	test.plan, err = test.daemon.plan(cfg)
	if err != nil {
		t.Fatal(err)
	}

	test.cycle()

	last := test.daemon.state.Events[len(test.daemon.state.Events)-1]
	if len(test.daemon.state.Open) != 0 || len(test.slack.sent) != 1 || last.Detail != noLongerRuns ||
		test.daemon.state.Runs[auditLoopAudit] != nil {
		t.Fatalf("open %d, sent %q, last event %+v", len(test.daemon.state.Open), subjects(test.slack), last)
	}
}

func TestMonitorRecordsNothingForARunCutShort(t *testing.T) {
	t.Parallel()

	test := newMonitorTest(t, monitorConfig)
	ctx, cancel := context.WithCancel(t.Context())

	test.audits.during = cancel
	test.audits.errs[auditARPWatch] = context.Canceled

	err := test.daemon.cycle(ctx, test.plan)
	if err != nil {
		t.Fatal(err)
	}

	if len(test.daemon.state.Runs) != 0 || len(test.daemon.state.Events) != 0 {
		t.Fatalf("a cut run left runs %+v, events %+v", test.daemon.state.Runs, test.daemon.state.Events)
	}
}

func TestMonitorOnceTellsFailuresThenOpenProblems(t *testing.T) {
	t.Parallel()

	test := newMonitorTest(t, monitorConfig)
	test.audits.errs[auditLoopAudit] = errSwitches
	test.report(auditARPAudit, nil, problemFinding(config.SeverityAlert, problemClaim))
	test.cycle()

	err := test.daemon.outcome(test.plan)
	if err == nil || !errors.Is(err, ErrAuditsFailed) || !strings.Contains(err.Error(), "loop-audit") {
		t.Errorf("outcome with a failure = %v", err)
	}

	delete(test.audits.errs, auditLoopAudit)
	test.cycle()

	err = test.daemon.outcome(test.plan)
	if err == nil || !errors.Is(err, action.ErrFindings) || !strings.Contains(err.Error(), "1 open problems") {
		t.Errorf("outcome with an open alert = %v", err)
	}
}

func TestMonitorOnceReportsAnUnwritableState(t *testing.T) {
	t.Parallel()

	test := newMonitorTest(t, monitorConfig)
	path := filepath.Join(test.daemon.dir, stateFile)

	// Block replacement after the monitor has loaded the state, even when running as root.
	test.audits.during = func() {
		err := os.MkdirAll(path, 0o700)
		if err != nil {
			t.Fatal(err)
		}
	}

	err := test.daemon.serve(t.Context(), true)
	if err == nil || !strings.Contains(err.Error(), "write monitor state") {
		t.Fatalf("monitor --once with a failed save = %v, want the write error", err)
	}
}

func TestMonitorRetriesSavingOnTheNextCycle(t *testing.T) {
	t.Parallel()

	test := newMonitorTest(t, monitorConfig)
	path := filepath.Join(test.daemon.dir, stateFile)
	test.report(auditARPAudit, nil, problemFinding(config.SeverityAlert, problemClaim))
	test.audits.during = func() {
		err := os.Mkdir(path, 0o700)
		if err != nil {
			t.Fatal(err)
		}

		test.audits.during = func() {}
	}

	test.daemon.wait = func(_ context.Context, pause time.Duration) error {
		err := os.Remove(path)
		if err != nil {
			t.Fatal(err)
		}

		test.clock = test.clock.Add(pause)
		test.daemon.wait = func(context.Context, time.Duration) error { return context.Canceled }

		return nil
	}

	err := test.daemon.serve(t.Context(), false)
	if err != nil || !strings.Contains(test.log.String(), "monitor state not saved") {
		t.Fatalf("serve = %v, log = %s", err, test.log)
	}

	saved, err := loadState(path, true)
	if err != nil || len(saved.Open) != 1 || !saved.Updated.Equal(test.clock) {
		t.Fatalf("state after retry = %+v, %v", saved, err)
	}

	test.wantSubjects(test.slack, "1 new alert")
}

func TestMonitorServeRefusesAStrangeStateAndASecondMonitor(t *testing.T) {
	t.Parallel()

	test := newMonitorTest(t, monitorConfig)
	path := filepath.Join(test.daemon.dir, stateFile)

	err := os.WriteFile(path, []byte(`{"version": 9}`), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	err = test.daemon.serve(t.Context(), true)
	if !errors.Is(err, errState) {
		t.Fatalf("serve with a newer state = %v", err)
	}

	err = os.Remove(path)
	if err != nil {
		t.Fatal(err)
	}

	// While one monitor serves, a second one is refused.
	test.audits.during = func() {
		test.audits.during = func() {}

		second := newMonitorTest(t, monitorConfig)
		second.daemon.dir = test.daemon.dir

		err = second.daemon.serve(t.Context(), true)
	}

	_ = test.daemon.serve(t.Context(), true) //nolint:errcheck // Only the second serve matters.

	if err == nil || !strings.Contains(err.Error(), "held by another process") {
		t.Fatalf("second monitor = %v", err)
	}

	saved, err := loadState(path, true)
	if err != nil || saved.Runs[auditARPAudit] == nil || saved.EverySeconds != 300 {
		t.Fatalf("saved state = %+v, %v", saved, err)
	}
}

func TestMonitorReloadKeepsThePlanWhenTheFileDoesNotLoad(t *testing.T) {
	t.Parallel()

	test := newMonitorTest(t, monitorConfig)
	path := filepath.Join(t.TempDir(), "netbrida.yaml")
	write := func(text string) {
		t.Helper()

		err := os.WriteFile(path, []byte(text+"  state: "+test.daemon.dir+"\n"), 0o600)
		if err != nil {
			t.Fatal(err)
		}
	}

	write(monitorConfig)

	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}

	test.daemon.cfg, test.daemon.stamp = cfg, config.StampOf(path)

	write(monitorConfig + "  monitor:\n    audits:\n      bogus: {}\n")

	if test.daemon.reload(test.plan) != test.plan ||
		!strings.Contains(test.log.String(), "configuration not reloaded") {
		t.Fatalf("a bad file replaced the plan\n%s", test.log)
	}

	write(monitorConfig + "  monitor:\n    every: 10m\n    audits:\n      arp-audit: {}\n")

	next := test.daemon.reload(test.plan)
	if next.names() != auditARPAudit || next.every != 10*time.Minute {
		t.Fatalf("reloaded plan = %s every %s\n%s", next.names(), next.every, test.log)
	}
}

func TestComposeListsAtMostTwentyNotices(t *testing.T) {
	t.Parallel()

	box := &channel{Error: "", Pending: []event{}, Dropped: 3, Failures: 0}
	found := problemFinding(config.SeverityWarning, problemTopology)
	found.Where = "sw-a"

	for range 25 {
		box.Pending = append(box.Pending, event{
			At: found.At, Type: eventOpened, Audit: auditLoopAudit, Channel: "", Problem: found.Problem, Detail: "",
			Finding: &found, Opened: found.At,
		})
	}

	message := compose("gateway", box)
	if message.Subject != "netbrida gateway: 25 new warnings" ||
		!strings.Contains(message.Body, "NEW warning loop-audit topology sw-a: detail of topology") ||
		!strings.Contains(message.Body, "... and 5 more") ||
		!strings.Contains(message.Body, "3 older notices dropped") || strings.Count(message.Body, "NEW") != 20 {
		t.Errorf("message = %+v", message)
	}
}

// A file edited by hand may null what netbrida always writes, or leave out its version.
func TestLoadStateFillsWhatAFileLeavesOutAndRefusesOneWithoutVersion(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), stateFile)

	err := os.WriteFile(path, []byte(`{"version": 1, "runs": null, "channels": null, "open": [null], "events": null}`),
		0o600)
	if err != nil {
		t.Fatal(err)
	}

	loaded, err := loadState(path, true)
	if err != nil || loaded.Open == nil || len(loaded.Open) != 0 || loaded.Events == nil {
		t.Fatalf("nulled state = %+v, %v", loaded, err)
	}

	// Neither panics on a nil map.
	loaded.run(auditARPAudit)
	loaded.channel("slack")

	err = os.WriteFile(path, []byte(`{"events": []}`), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	_, err = loadState(path, false)
	if !errors.Is(err, errState) {
		t.Errorf("state without version = %v", err)
	}
}

// A problem that opens while no channel is configured is told to the first one the configuration gets.
func TestMonitorTellsAnOpenProblemToTheFirstChannel(t *testing.T) {
	t.Parallel()

	test := newMonitorTest(t, monitorConfig)
	configured := test.plan.rules.channels
	test.plan.senders, test.plan.rules.channels = nil, nil
	test.report(auditARPAudit, nil, problemFinding(config.SeverityAlert, problemClaim))
	test.cycle()
	test.cycle()

	if open := test.daemon.state.Open; len(open) != 1 || !open[0].Notified.IsZero() ||
		len(test.daemon.state.Events) != 1 {
		t.Fatalf("open %+v with %d events; want one, notified to nobody", open, len(test.daemon.state.Events))
	}

	test.plan.senders, test.plan.rules.channels = []sender{test.slack}, configured
	test.cycle()
	test.cycle()

	if len(test.slack.sent) != 1 || test.daemon.state.Open[0].Notified.IsZero() {
		t.Fatalf("the new channel got %q; want the open problem once", subjects(test.slack))
	}
}

func TestMonitorKeepsTheResolutionOfAnUnsentProblemInHistoryOnly(t *testing.T) {
	t.Parallel()

	test := newMonitorTest(t, monitorConfig)
	test.plan.senders, test.plan.rules.channels = nil, nil
	test.report(auditARPAudit, nil, problemFinding(config.SeverityAlert, problemClaim))
	test.cycle()

	test.plan.senders, test.plan.rules.channels = []sender{test.slack}, []string{test.slack.Name()}
	test.report(auditARPAudit, nil)

	for range cleanRuns {
		test.cycle()
	}

	if got := strings.Join(types(test.daemon.state.Events), ","); got != "opened arp-audit,resolved arp-audit" {
		t.Fatalf("events = %q, want both the opening and resolution", got)
	}

	test.wantSubjects(test.slack)
}

// ending ends the run of the monitor once it has sent the message, and fails with fail.
type ending struct {
	*fakeSender

	end  context.CancelFunc
	fail error
}

func (e *ending) Send(ctx context.Context, message *notify.Message) error {
	err := e.fakeSender.Send(ctx, message)
	e.end()

	return errors.Join(err, e.fail)
}

func TestMonitorForgetsTheNoticesAChannelTook(t *testing.T) {
	t.Parallel()

	for name, fail := range map[string]error{
		"while the monitor stops":  nil,
		"for some recipients only": fmt.Errorf("%w: 550", notify.ErrPartial),
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			test := newMonitorTest(t, monitorConfig)
			ctx, cancel := context.WithCancel(t.Context())

			defer cancel()

			end := cancel
			if fail != nil {
				end = func() {}
			}

			test.plan.senders = []sender{&ending{fakeSender: test.slack, end: end, fail: fail}}
			test.report(auditARPAudit, nil, problemFinding(config.SeverityAlert, problemClaim))

			err := test.daemon.cycle(ctx, test.plan)
			if err != nil {
				t.Fatal(err)
			}

			box := test.daemon.state.channel(test.slack.Name())
			if len(test.slack.sent) != 1 || len(box.Pending) != 0 || box.Failures != 0 {
				t.Fatalf("sent %d, box %+v", len(test.slack.sent), box)
			}
		})
	}
}

func TestMonitorOnceCutShortIsNoSuccess(t *testing.T) {
	t.Parallel()

	test := newMonitorTest(t, monitorConfig)
	ctx, cancel := context.WithCancel(t.Context())
	test.audits.during = cancel

	err := test.daemon.serve(ctx, true)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("serve = %v; want the signal that cut the audits short", err)
	}
}

// What is wrong may be another file the configuration names, whose mode does not change the one of the configuration.
func TestMonitorReloadTriesAgainAConfigurationItRefused(t *testing.T) {
	t.Parallel()

	test := newMonitorTest(t, monitorConfig)
	dir := t.TempDir()
	path, secret := filepath.Join(dir, "netbrida.yaml"), filepath.Join(dir, "webhook")
	text := monitorConfig + "  state: " + test.daemon.dir + "\n"

	write := func(name, content string, mode os.FileMode) {
		t.Helper()

		err := os.WriteFile(name, []byte(content), mode)
		if err != nil {
			t.Fatal(err)
		}
	}

	write(path, text, 0o600)

	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}

	test.daemon.cfg, test.daemon.stamp, test.daemon.senders = cfg, config.StampOf(path), channels

	write(secret, "https://192.0.2.1/hook\n", 0o644)
	write(path, text+"  monitor: {slack: {webhook_file: "+secret+"}}\n", 0o600)

	for range 3 {
		if test.daemon.reload(test.plan) != test.plan {
			t.Fatal("a webhook others can read is in use")
		}
	}

	if told := strings.Count(test.log.String(), "configuration not reloaded"); told != 1 {
		t.Fatalf("the refusal is told %d times\n%s", told, test.log)
	}

	err = os.Chmod(secret, 0o600)
	if err != nil {
		t.Fatal(err)
	}

	if next := test.daemon.reload(test.plan); len(next.senders) != 1 {
		t.Fatalf("the fixed configuration has %d channels\n%s", len(next.senders), test.log)
	}
}

func TestMonitorIncludesConfiguredUniFiByDefault(t *testing.T) {
	t.Parallel()

	const devices = `
unifi:
  primary: {address: 192.0.2.1, site: default, api_key_file: /example/key}
devices:
  ap1: {type: unifi, family: ap, address: 192.0.2.2, unifi: {controller: primary, mac: '00:00:5e:00:53:01'}}
`

	disabled := strings.Replace(devices, "type: unifi", "type: unifi, disabled: true", 1)
	if names := newMonitorTest(t, monitorConfig+disabled).plan.names(); strings.Contains(names, auditUniFi) {
		t.Errorf("audits with only a disabled AP = %s", names)
	}

	for extra, want := range map[string]string{
		"": "arp-watch,arp-audit,loop-audit,poison-audit,unifi-audit",
		"  monitor:\n    audits:\n      loop-audit: {}\n":  "loop-audit",
		"  monitor:\n    audits:\n      unifi-audit: {}\n": "unifi-audit",
	} {
		if names := newMonitorTest(t, monitorConfig+extra+devices).plan.names(); names != want {
			t.Errorf("audits = %s; want %s", names, want)
		}
	}
}
