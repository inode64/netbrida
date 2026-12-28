package network

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/inode64/netbrida/internal/history"
)

func TestLANAuditsRecordTheirFindingsInTheHistory(t *testing.T) {
	t.Parallel()

	audit := learnedAndJoined(t)
	audit.report()

	store, err := history.Open(t.Context(), history.Path(audit.cfg))
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = store.Close() }() //nolint:errcheck // Read only.

	entries, err := store.Findings(t.Context(), &history.Filter{
		Since: time.Unix(0, 0), Until: audit.clock, IP: "", MAC: "", Kind: kindNewStation, Audit: "", Where: "",
		Severity: 0, Limit: 10,
	})
	if err != nil || len(entries) != 3 || !slices.ContainsFunc(entries, func(entry history.Entry) bool {
		return entry.MAC == newHostMAC && entry.Where == testPrinterAt && entry.IP == testNewHostIP &&
			entry.Audit == "arp-audit" && entry.Problem == "new-station|"+newHostMAC && entry.Reports == 1
	}) {
		t.Fatalf("new stations in the history = %+v, %v", entries, err)
	}
}

func TestAHistoryThatCannotBeWrittenLeavesANote(t *testing.T) {
	t.Parallel()

	audit := learnedAndJoined(t)
	blocker := filepath.Join(t.TempDir(), "file")

	err := os.WriteFile(blocker, nil, 0o600)
	if err != nil {
		t.Fatal(err)
	}

	audit.cfg.Global.History.Path = filepath.Join(blocker, "history.db")
	report := audit.report()

	if len(stationsOf(report.Findings)) != 3 || !slices.ContainsFunc(report.Notes, func(note string) bool {
		return strings.HasPrefix(note, "history: ") && strings.HasSuffix(note, "this run is not recorded")
	}) {
		t.Fatalf("findings %q, notes %q", problemsOf(report.Findings), report.Notes)
	}
}
