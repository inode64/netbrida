package history

import (
	"database/sql"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/inode64/netbrida/internal/config"
)

const (
	testIP        = "192.0.2.10"
	testOldIP     = "192.0.2.9"
	testMAC       = "00:00:5e:00:53:01"
	testOtherMAC  = "00:00:5e:00:53:02"
	testWhere     = "sw-a gi3"
	testInterface = "eth0"
	testAudit     = "arp-audit"
	testOpened    = "opened"
	testFailed    = "failed"
	kindChanged   = "changed"
	kindCrowded   = "crowded-port"
	kindAddressed = "readdressed"
	kindNew       = "new"
	testKept      = 30 * 24 * time.Hour
)

// testStart is when the tests begin.
func testStart() time.Time { return time.Date(2026, 1, 5, 10, 0, 0, 0, time.UTC) }

// anything is a filter that asks for every entry.
func anything() *Filter {
	return &Filter{
		Since: time.Time{}, Until: time.Time{}, IP: "", MAC: "", Kind: "", Audit: "", Where: "", Severity: 0,
		Limit: mostLimit,
	}
}

// asking is anything changed by ask.
func asking(ask func(asked *Filter)) *Filter {
	asked := anything()
	ask(asked)

	return asked
}

func openTest(t *testing.T) *Store {
	t.Helper()

	store, err := Open(t.Context(), filepath.Join(t.TempDir(), "sub", fileName))
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		err := store.Close()
		if err != nil {
			t.Error(err)
		}
	})

	return store
}

// changed is an address that a MAC address took from another, at.
func changed(at time.Time, severity string) Finding {
	return Finding{
		At: at, Severity: severity, Kind: kindChanged, IP: testIP, MAC: testMAC, Previous: testOtherMAC,
		Interface: testInterface, Where: "", Detail: "",
		Problem: kindChanged + "|" + testIP + "|" + testMAC + "|" + testOtherMAC,
	}
}

// crowded is a switch port with too many MAC addresses, which tells no time.
func crowded(where, detail string) Finding {
	return Finding{
		At: time.Time{}, Severity: config.SeverityWarning, Kind: kindCrowded, IP: "", MAC: "", Previous: "",
		Interface: "", Where: where, Detail: detail, Problem: kindCrowded + "|" + testWhere,
	}
}

// failure is an event without a finding.
func failure(at time.Time) Event {
	return Event{
		At: at, Opened: time.Time{}, Finding: nil, Type: testFailed, Audit: "arp-watch", Channel: "", Problem: "",
		Detail: "no switch answered",
	}
}

func (s *Store) all(t *testing.T) []Entry {
	t.Helper()

	entries, err := s.Findings(t.Context(), anything())
	if err != nil {
		t.Fatal(err)
	}

	return entries
}

func (s *Store) record(t *testing.T, now time.Time, found ...Finding) {
	t.Helper()

	err := s.Record(t.Context(), testAudit, found, now, testKept)
	if err != nil {
		t.Fatal(err)
	}
}

// byKind is the entry of each kind.
func byKind(entries []Entry) map[string]Entry {
	kinds := map[string]Entry{}
	for _, entry := range entries {
		kinds[entry.Kind] = entry
	}

	return kinds
}

func TestRecordKeepsAProblemThatLastsAsOneEntry(t *testing.T) {
	t.Parallel()

	store := openTest(t)
	happened, later := testStart().Add(-time.Minute), testStart().Add(5*time.Minute)

	store.record(t, testStart(), changed(happened, config.SeverityWarning), crowded(testWhere, "8 MAC addresses"))
	store.record(t, later, changed(happened, config.SeverityWarning), crowded("", "9 MAC addresses"))

	entries := byKind(store.all(t))
	change, port := entries[kindChanged], entries[kindCrowded]

	if len(entries) != 2 || change.Reports != 2 || !change.FirstSeen.Equal(happened) ||
		!change.LastSeen.Equal(happened) || !change.Reported.Equal(later) || change.Interface != testInterface ||
		change.Audit != testAudit || change.Previous != testOtherMAC {
		t.Errorf("change = %+v", entries)
	}

	// What tells no time lasts from the first run that reported it to the last; the latest detail is kept, and
	// the port it left out stays.
	if port.Reports != 2 || !port.FirstSeen.Equal(testStart()) || !port.LastSeen.Equal(later) ||
		port.Detail != "9 MAC addresses" || port.Where != testWhere {
		t.Errorf("port = %+v", port)
	}
}

func TestRecordOpensAnotherEntryAfterADayOrWhenMoreSevere(t *testing.T) {
	t.Parallel()

	store := openTest(t)
	store.record(t, testStart(), changed(testStart(), config.SeverityWarning))

	later := testStart().Add(sameWithin + time.Minute)
	store.record(t, later, changed(later, config.SeverityWarning), changed(later, config.SeverityAlert))

	if entries := store.all(t); len(entries) != 3 {
		t.Fatalf("entries = %+v", entries)
	}
}

func TestRecordDropsWhatTheRetentionLeftBehind(t *testing.T) {
	t.Parallel()

	store := openTest(t)
	store.record(t, testStart(), changed(testStart(), config.SeverityWarning))

	err := store.RecordEvents(t.Context(), []Event{failure(testStart())}, testStart(), testKept)
	if err != nil {
		t.Fatal(err)
	}

	store.record(t, testStart().Add(testKept+time.Hour), crowded(testWhere, ""))

	entries := store.all(t)
	events, err := store.Events(t.Context(), anything())

	if err != nil || len(entries) != 1 || entries[0].Kind != kindCrowded || len(events) != 0 {
		t.Fatalf("after the retention: %+v, events %+v, %v", entries, events, err)
	}
}

func TestFindingsMatchAddressesPortsAndSeverity(t *testing.T) {
	t.Parallel()

	store := openTest(t)
	readdressed := Finding{
		At: testStart(), Severity: config.SeverityWarning, Kind: kindAddressed, IP: testIP, MAC: testOtherMAC,
		Previous: testOldIP, Interface: testInterface, Where: "sw-b gi2", Detail: "",
		Problem: kindAddressed + "|" + testOtherMAC,
	}
	pairing := Finding{
		At: testStart(), Severity: "info", Kind: kindNew, IP: "192.0.2.11", MAC: testMAC, Previous: "",
		Interface: testInterface, Where: "", Detail: "", Problem: kindNew + "|192.0.2.11|" + testMAC,
	}

	store.record(t, testStart(), changed(testStart(), config.SeverityAlert), readdressed, pairing,
		crowded(testWhere, ""))

	for _, check := range []struct {
		ask  func(asked *Filter)
		want []string
	}{
		{func(asked *Filter) { asked.IP = testOldIP }, []string{kindAddressed}},
		{func(asked *Filter) { asked.IP = testIP }, []string{kindChanged, kindAddressed}},
		{func(asked *Filter) { asked.MAC = testOtherMAC }, []string{kindChanged, kindAddressed}},
		{func(asked *Filter) { asked.MAC, asked.Severity = testMAC, 1 }, []string{kindChanged}},
		{func(asked *Filter) { asked.Where = "sw-" }, []string{kindCrowded, kindAddressed}},
		{func(asked *Filter) { asked.Kind = kindNew }, []string{kindNew}},
		{func(asked *Filter) { asked.Severity = 2 }, []string{kindChanged}},
		{func(asked *Filter) { asked.Audit = "loop-audit" }, []string{}},
		{func(asked *Filter) { asked.Until = testStart().Add(-time.Second) }, []string{}},
		{func(asked *Filter) { asked.Since = testStart().Add(time.Second) }, []string{}},
		{func(asked *Filter) { asked.Limit = 1 }, []string{kindCrowded}},
	} {
		entries, err := store.Findings(t.Context(), asking(check.ask))
		if err != nil {
			t.Fatal(err)
		}

		kinds := make([]string, 0, len(entries))
		for _, entry := range entries {
			kinds = append(kinds, entry.Kind)
		}

		slices.Sort(kinds)

		if !slices.Equal(kinds, check.want) {
			t.Errorf("%+v: kinds = %q; want %q", asking(check.ask), kinds, check.want)
		}
	}
}

func TestEventsKeepTheirFinding(t *testing.T) {
	t.Parallel()

	store := openTest(t)
	found := changed(testStart().Add(-time.Minute), config.SeverityAlert)

	err := store.RecordEvents(t.Context(), []Event{
		{
			At: testStart(), Opened: testStart(), Finding: &found, Type: testOpened, Audit: testAudit, Channel: "",
			Problem: found.Problem, Detail: "",
		},
		failure(testStart().Add(time.Minute)),
	}, testStart(), testKept)
	if err != nil {
		t.Fatal(err)
	}

	events, err := store.Events(t.Context(), anything())
	if err != nil || len(events) != 2 || events[0].Type != testFailed || events[0].Finding != nil ||
		events[1].Finding == nil || *events[1].Finding != found || !events[1].Opened.Equal(testStart()) {
		t.Fatalf("events = %+v, %v", events, err)
	}

	// Asking for a severity or an address leaves out the events without a finding, but not for an audit.
	for _, check := range []struct {
		ask  func(asked *Filter)
		want string
	}{
		{func(asked *Filter) { asked.Severity = 1 }, testOpened},
		{func(asked *Filter) { asked.MAC = testMAC }, testOpened},
		{func(asked *Filter) { asked.Audit = "arp-watch" }, testFailed},
	} {
		events, err = store.Events(t.Context(), asking(check.ask))
		if err != nil || len(events) != 1 || events[0].Type != check.want {
			t.Errorf("%+v: events = %+v, %v", asking(check.ask), events, err)
		}
	}
}

func TestOpenCreatesTheDatabaseForItsOwnerAndRefusesNewerOnes(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "a?b#c%d.db")

	store, err := Open(t.Context(), path)
	if err == nil {
		err = store.Close()
	}

	info, statErr := os.Stat(path)
	if err != nil || statErr != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("Open = %v; %v %v", err, info, statErr)
	}

	database, err := sql.Open("sqlite", "file:"+uriPath(path))
	if err == nil {
		_, err = database.ExecContext(t.Context(), "PRAGMA user_version = 2")
		err = errors.Join(err, database.Close())
	}

	if err != nil {
		t.Fatal(err)
	}

	_, err = Open(t.Context(), path)
	if !errors.Is(err, errSchema) {
		t.Errorf("Open of version 2 = %v", err)
	}
}

func TestOpenRefusesAFileThatIsNotADatabase(t *testing.T) {
	t.Parallel()

	path := filepath.Join(t.TempDir(), "notes.txt")

	err := os.WriteFile(path, []byte("not a database, but text long enough to fill a header of SQLite\n"), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	_, err = Open(t.Context(), path)
	if !errors.Is(err, errSchema) {
		t.Errorf("Open of a text file = %v", err)
	}
}

// missing tells whether there is no file at path.
func missing(t *testing.T, path string) bool {
	t.Helper()

	_, err := os.Stat(path)

	return errors.Is(err, os.ErrNotExist)
}

func TestKeepRecordsOnlyWhatThereIsUnlessDisabled(t *testing.T) {
	t.Parallel()

	cfg := testConfig(t)
	path := Path(cfg)
	found := []Finding{changed(testStart(), config.SeverityAlert)}

	err := Keep(t.Context(), cfg, testAudit, nil, testStart())
	if err != nil || !missing(t, path) {
		t.Fatalf("nothing found: %v", err)
	}

	cfg.Global.History.Disabled = true

	err = errors.Join(Keep(t.Context(), cfg, testAudit, found, testStart()),
		KeepEvents(t.Context(), cfg, []Event{failure(testStart())}, testStart()))
	if err != nil || !missing(t, path) {
		t.Fatalf("disabled: %v", err)
	}

	cfg.Global.History.Disabled = false
	cfg.Global.History.Path = filepath.Join(t.TempDir(), "lan.db")

	err = Keep(t.Context(), cfg, testAudit, found, testStart())
	if err != nil || missing(t, cfg.Global.History.Path) || !missing(t, path) {
		t.Fatalf("path: %v", err)
	}
}
