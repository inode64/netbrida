package monitor

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	historydb "github.com/inode64/netbrida/internal/history"
)

// storedEvents are the type and audit of each event the history database holds, oldest first.
func (m *monitorTest) storedEvents() []string {
	m.t.Helper()

	store, err := historydb.Open(m.t.Context(), historydb.Path(m.daemon.cfg))
	if err != nil {
		m.t.Fatal(err)
	}

	defer func() { _ = store.Close() }() //nolint:errcheck // Read only.

	events, err := store.Events(m.t.Context(), &historydb.Filter{
		Since: time.Time{}, Until: time.Time{}, IP: "", MAC: "", Kind: "", Audit: "", Where: "", Severity: 0,
		Limit: 100,
	})
	if err != nil {
		m.t.Fatal(err)
	}

	list := []string{}
	for _, item := range slices.Backward(events) {
		list = append(list, item.Type+" "+item.Audit)
	}

	return list
}

func TestTheMonitorWritesItsEventsToTheHistory(t *testing.T) {
	t.Parallel()

	test := historyTest(t)
	stored := test.storedEvents()

	slices.Sort(stored)

	if !slices.Equal(stored, []string{
		eventFailed + " " + auditARPWatch, eventOpened + " " + auditARPAudit, eventOpened + " " + auditLoopAudit,
	}) {
		t.Fatalf("stored events = %q", stored)
	}

	if len(test.daemon.state.unrecorded) != 0 {
		t.Errorf("left unrecorded: %+v", test.daemon.state.unrecorded)
	}
}

func TestEventsTheHistoryCannotTakeWaitForTheNextCycle(t *testing.T) {
	t.Parallel()

	test := newMonitorTest(t, monitorConfig)
	test.report(auditARPAudit, nil)
	test.audits.errs[auditARPWatch] = errSwitches
	blocker := filepath.Join(t.TempDir(), "file")

	err := os.WriteFile(blocker, nil, 0o600)
	if err != nil {
		t.Fatal(err)
	}

	stored := test.daemon.cfg.Global.History.Path
	test.daemon.cfg.Global.History.Path = filepath.Join(blocker, "history.db")
	test.cycle()

	if len(test.daemon.state.unrecorded) != 1 || !strings.Contains(test.log.String(), "history not written") {
		t.Fatalf("unrecorded %+v; log %s", test.daemon.state.unrecorded, test.log)
	}

	test.daemon.cfg.Global.History.Path = stored
	test.audits.errs[auditARPWatch] = nil
	test.cycle()

	if events := test.storedEvents(); !slices.Equal(events, []string{
		eventFailed + " " + auditARPWatch, eventRecovered + " " + auditARPWatch,
	}) {
		t.Fatalf("stored events = %q", events)
	}
}
