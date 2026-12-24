package monitor

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/metrics"
)

func TestMetricsTellWhatTheMonitorKeeps(t *testing.T) {
	t.Parallel()

	test := newMonitorTest(t, monitorConfig)
	test.audits.during = func() { test.clock = test.clock.Add(1500 * time.Millisecond) }
	test.audits.errs[auditARPWatch] = errSwitches
	test.report(auditARPAudit, nil, problemFinding(config.SeverityAlert, problemClaim))
	test.report(auditLoopAudit, []string{"sw-b"}, problemFinding(config.SeverityWarning, problemTopology))
	test.slack.fail = errOffline
	test.cycle()

	gauges, err := Metrics(test.daemon.dir)
	if err != nil {
		t.Fatal(err)
	}

	// No address, name or message of a finding, only audits, severities and channels.
	want, err := os.ReadFile(filepath.Join("testdata", "metrics.prom"))
	if err != nil {
		t.Fatal(err)
	}

	if got := metrics.Text(gauges); got != string(want) {
		t.Errorf("metrics =\n%s\nwant\n%s", got, want)
	}
}

func TestMetricsNeedAStateTheyKnow(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()

	gauges, err := Metrics(dir)
	if err != nil || len(gauges) != 0 {
		t.Fatalf("Metrics without a monitor = %v, %v; want none", gauges, err)
	}

	err = os.WriteFile(filepath.Join(dir, stateFile), []byte("{"), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	_, err = Metrics(dir)
	if err == nil {
		t.Fatal("Metrics took a broken state")
	}
}
