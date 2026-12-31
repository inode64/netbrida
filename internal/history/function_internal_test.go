package history

import (
	"bytes"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
)

// historyAt runs the history function an hour after testStart with args, as the command line would, and
// returns its output.
func historyAt(t *testing.T, cfg *config.Config, args map[string]any) (string, error) {
	t.Helper()

	return historyFor(t, cfg, nil, args)
}

// historyFor is historyAt for a client with access on each device.
func historyFor(
	t *testing.T, cfg *config.Config, access func(*config.Device) config.Level, args map[string]any,
) (string, error) {
	t.Helper()

	raw, err := json.Marshal(args)
	if err != nil {
		t.Fatal(err)
	}

	spec := (&reader{now: func() time.Time { return testStart().Add(time.Hour) }}).spec()

	given, err := action.DecodeJSON(spec.Params, raw)
	if err != nil {
		t.Fatal(err)
	}

	catalog, err := action.NewCatalog(nil, []*action.Spec{spec})
	if err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer

	err = catalog.Run(t.Context(), &action.Invocation{
		Config: cfg, Out: &out, Progress: nil, Access: access, Args: given, Device: "", Function: spec.Name,
		Limit: config.LevelRead,
	})

	return out.String(), err
}

func historyJSON(t *testing.T, cfg *config.Config, args map[string]any) *report {
	t.Helper()

	args[paramJSON] = true

	output, err := historyAt(t, cfg, args)
	if err != nil {
		t.Fatalf("history %v = %v", args, err)
	}

	shown := new(report)

	err = json.Unmarshal([]byte(output), shown)
	if err != nil {
		t.Fatalf("history %v printed %q: %v", args, output, err)
	}

	return shown
}

func testConfig(t *testing.T) *config.Config {
	t.Helper()

	cfg, err := config.Parse([]byte("global:\n  state: " + t.TempDir() + "\n"))
	if err != nil {
		t.Fatal(err)
	}

	return cfg
}

// recorded is a history where arp-watch found an address taken from another MAC address and a crowded port,
// and the monitor opened the first as a problem.
func recorded(t *testing.T) *config.Config {
	t.Helper()

	cfg := testConfig(t)
	found := changed(testStart(), config.SeverityAlert)

	err := errors.Join(Keep(t.Context(), cfg, "arp-watch", []Finding{found, crowded(testWhere, "")}, testStart()),
		KeepEvents(t.Context(), cfg, []Event{{
			At: testStart(), Opened: testStart(), Finding: &found, Type: testOpened, Audit: testAudit, Channel: "",
			Problem: found.Problem, Detail: "",
		}}, testStart()))
	if err != nil {
		t.Fatal(err)
	}

	return cfg
}

func TestHistoryWithoutADatabaseCreatesNone(t *testing.T) {
	t.Parallel()

	cfg := testConfig(t)
	cfg.Global.History.Disabled = true

	shown := historyJSON(t, cfg, map[string]any{})
	if shown.Findings != nil || shown.Database != Path(cfg) || len(shown.Notes) != 2 ||
		!strings.HasPrefix(shown.Notes[0], "there is no history yet") {
		t.Fatalf("history = %+v", shown)
	}

	if !missing(t, Path(cfg)) {
		t.Error("the history was created")
	}
}

func TestHistoryFindsByAddressAndTime(t *testing.T) {
	t.Parallel()

	cfg := recorded(t)

	shown := historyJSON(t, cfg, map[string]any{paramMAC: "00-00-5E-00-53-02"})
	if shown.Findings == nil || len(*shown.Findings) != 1 || (*shown.Findings)[0].Kind != kindChanged ||
		shown.Events != nil || len(shown.Notes) != 0 {
		t.Fatalf("history by MAC = %+v", shown)
	}

	shown = historyJSON(t, cfg, map[string]any{paramEvents: true, paramSince: "2026-01-05"})
	if shown.Events == nil || len(*shown.Events) != 1 || (*shown.Events)[0].Finding == nil {
		t.Fatalf("events = %+v", shown)
	}

	// Half an hour back from an hour after the start does not reach it.
	if shown = historyJSON(t, cfg, map[string]any{paramSince: "30m"}); len(*shown.Findings) != 0 {
		t.Fatalf("since 30m = %+v", *shown.Findings)
	}

	// Until alone asks for the day before it, even one before the last day.
	if shown = historyJSON(t, cfg, map[string]any{paramUntil: "30m"}); len(*shown.Findings) != 2 {
		t.Fatalf("until 30m = %+v", *shown.Findings)
	}

	if shown = historyJSON(t, cfg, map[string]any{paramUntil: "25h"}); len(*shown.Findings) != 0 {
		t.Fatalf("until 25h = %+v", *shown.Findings)
	}
}

func TestHistoryPrintsTables(t *testing.T) {
	t.Parallel()

	cfg := recorded(t)

	output, err := historyAt(t, cfg, map[string]any{paramSince: "2h"})
	if err != nil || !strings.Contains(output, "FIRST SEEN") || !regexp.MustCompile(
		`alert\s+changed\s+192\.0\.2\.10\s+00:00:5e:00:53:01\s+00:00:5e:00:53:02\s+-\s+arp-watch`,
	).MatchString(output) {
		t.Fatalf("table = %q, %v", output, err)
	}

	output, err = historyAt(t, cfg, map[string]any{paramEvents: true, paramSince: "2h"})
	if err != nil || !regexp.MustCompile(`opened\s+arp-audit\s+alert\s+changed`).MatchString(output) {
		t.Fatalf("events table = %q, %v", output, err)
	}

	output, err = historyAt(t, cfg, map[string]any{paramKind: "none"})
	if err != nil || !strings.Contains(output, "no entry") {
		t.Fatalf("nothing = %q, %v", output, err)
	}

	output, err = historyAt(t, cfg, map[string]any{paramEvents: true, paramKind: "none"})
	if err != nil || !strings.Contains(output, "no event") {
		t.Fatalf("no event = %q, %v", output, err)
	}
}

func TestHistoryRefusesWrongArguments(t *testing.T) {
	t.Parallel()

	cfg := testConfig(t)

	for _, args := range []map[string]any{
		{paramIP: "192.0.2"},
		{paramMAC: "00:00:5e"},
		{paramSeverity: "notice"},
		{paramLimit: 0},
		{paramLimit: mostLimit + 1},
		{paramSince: "yesterday"},
		{paramUntil: "-1h"},
		{paramSince: "1h", paramUntil: "2h"},
	} {
		_, err := historyAt(t, cfg, args)
		if !errors.Is(err, action.ErrArguments) {
			t.Errorf("history %v = %v; want ErrArguments", args, err)
		}
	}
}

func TestMomentTakesDurationsAndLocalDates(t *testing.T) {
	t.Parallel()

	for text, want := range map[string]string{
		"6h":                  "2026-01-05 04:00:00 UTC",
		"0s":                  "2026-01-05 10:00:00 UTC",
		"2026-01-02":          "2026-01-02 00:00:00",
		"2026-01-02 08:30":    "2026-01-02 08:30:00",
		"2026-01-02 08:30:15": "2026-01-02 08:30:15",
	} {
		got, err := moment(text, testStart(), paramSince)
		if !strings.HasSuffix(want, "UTC") {
			got = got.Local() //nolint:gosmopolitan // A date is a local time, as the function reads it.
		}

		if err != nil || !strings.HasPrefix(got.Format(time.DateTime+" MST"), want) {
			t.Errorf("moment(%q) = %v, %v; want %v", text, got, err, want)
		}
	}

	got, err := moment("2026-01-02T08:30:00Z", testStart(), paramSince)
	if err != nil || !got.Equal(time.Date(2026, 1, 2, 8, 30, 0, 0, time.UTC)) {
		t.Errorf("RFC 3339 = %v, %v", got, err)
	}
}

// canary-audit keeps a link-local source with its interface.
func TestHistoryFindsALinkLocalAddressWithItsInterface(t *testing.T) {
	t.Parallel()

	cfg := testConfig(t)
	found := changed(testStart(), config.SeverityAlert)
	found.IP = "fe80::5%eth0"

	other := found
	other.IP, other.Problem = "fe80::55%eth0", "another"

	err := Keep(t.Context(), cfg, "canary-audit", []Finding{found, other}, testStart())
	if err != nil {
		t.Fatal(err)
	}

	shown := historyJSON(t, cfg, map[string]any{paramIP: "fe80::5"})
	if shown.Findings == nil || len(*shown.Findings) != 1 || (*shown.Findings)[0].IP != found.IP {
		t.Fatalf("history of fe80::5 = %+v", shown)
	}
}

// The caller may not read sw-device, whose entry is the latest: it does not take the place of one that stays.
func TestHistoryCountsTheLimitAfterTheHiddenPlaces(t *testing.T) {
	t.Parallel()

	const secret = "sw-device"

	cfg, err := config.Parse([]byte("global: {user: admin, mcp: {access: read}, state: " + t.TempDir() + "}\n" +
		"devices:\n  sw-a: {address: 192.0.2.20, type: switch}\n  " + secret +
		": {address: 192.0.2.25, type: switch, mcp: {access: none}}\n"))
	if err != nil {
		t.Fatal(err)
	}

	for index, place := range []string{"sw-a gi1", secret + " gi1"} {
		found := crowded(place, "")
		found.At = testStart().Add(time.Duration(index) * time.Minute)
		found.Problem = found.Kind + "|" + place

		err = errors.Join(Keep(t.Context(), cfg, "arp-audit", []Finding{found}, found.At),
			KeepEvents(t.Context(), cfg, []Event{{
				At: found.At, Opened: found.At, Finding: &found, Type: testOpened, Audit: testAudit, Channel: "",
				Problem: found.Problem, Detail: "",
			}}, found.At))
		if err != nil {
			t.Fatal(err)
		}
	}

	for _, events := range []bool{false, true} {
		output, runErr := historyFor(t, cfg, cfg.Access,
			map[string]any{paramWhere: "sw-", paramLimit: 1, paramEvents: events, paramJSON: true})
		if runErr != nil || !strings.Contains(output, "sw-a gi1") || strings.Contains(output, secret) {
			t.Errorf("events %t: history of sw- with limit 1 = %v\n%s", events, runErr, output)
		}

		// The word "device" is in both the hidden name and the text that replaces it.
		output, runErr = historyFor(t, cfg, cfg.Access, map[string]any{paramWhere: "device", paramEvents: events})
		if runErr != nil || strings.Contains(output, "gi1") {
			t.Errorf("events %t: a hidden name matched the place filter: %v\n%s", events, runErr, output)
		}

		output, runErr = historyFor(t, cfg, cfg.Access, map[string]any{paramWhere: "gi1", paramEvents: events})
		if runErr != nil || strings.Count(output, "gi1") != 2 || strings.Contains(output, secret) {
			t.Errorf("events %t: both ports should still be searchable: %v\n%s", events, runErr, output)
		}
	}
}
