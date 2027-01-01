package cli_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

const backupMetric = "netbrida_backup_last_timestamp_seconds"

// metricsConfig is a configuration whose state and backups directories are in the directory it returns too.
func metricsConfig(t *testing.T, devices string) (string, string) {
	t.Helper()

	dir := t.TempDir()
	path := filepath.Join(dir, "netbrida.yaml")
	writeText(t, path, "global:\n  user: admin\n  password: Secret123\n  state: "+dir+"/state\n  backups: "+
		dir+"/backups\n"+devices)

	return path, dir
}

func writeText(t *testing.T, path, text string) {
	t.Helper()

	err := os.MkdirAll(filepath.Dir(path), 0o700)
	if err == nil {
		err = os.WriteFile(path, []byte(text), 0o600)
	}

	if err != nil {
		t.Fatal(err)
	}
}

func TestMetricsTellTheLatestBackupOfEachDevice(t *testing.T) {
	t.Parallel()

	path, dir := metricsConfig(t, "devices:\n"+
		"  sw1: {address: 192.0.2.1, type: switch}\n"+
		"  sw2: {address: 192.0.2.2, type: switch, family: dlink-dgs1210}\n"+
		"  sw3: {address: 192.0.2.6, type: switch, disabled: true}\n"+
		"  cam: {address: 192.0.2.3, type: camera, family: dahua}\n"+
		"  phone: {address: 192.0.2.4, type: phone}\n"+
		"  sip: {address: 192.0.2.5, type: phone, family: sip}\n")
	writeText(t, filepath.Join(dir, "backups", "sw1-20260104-101010.cfg"), "old")
	writeText(t, filepath.Join(dir, "backups", "sw1-20260105-101010.cfg"), "new")

	made := time.Date(2026, 1, 5, 10, 10, 10, 0, time.Local) //nolint:gosmopolitan // The zone of the file names.

	want := fmt.Sprintf(
		"# HELP %[1]s When the latest backup of the device was made, as Unix time, 0 when it has none.\n"+
			"# TYPE %[1]s gauge\n%[1]s{device=\"sw1\"} %[2]d\n%[1]s{device=\"sw2\"} 0\n",
		backupMetric,
		made.Unix(),
	)

	stdout, stderr, err := run(t, "", "-c", path, metricsCommand)
	if err != nil || stdout != want || stderr != "" {
		t.Errorf("metrics = %q, %q, %v; want %q", stdout, stderr, err, want)
	}
}

func TestMetricsLeaveOutWhatTheyCannotRead(t *testing.T) {
	t.Parallel()

	path, dir := metricsConfig(t, "devices:\n  sw1: {address: 192.0.2.1, type: switch}\n")
	writeText(t, filepath.Join(dir, "state", "monitor.json"), "{")

	stdout, stderr, err := run(t, "", "-c", path, metricsCommand)
	if err != nil || !strings.Contains(stdout, backupMetric+`{device="sw1"} 0`) ||
		!strings.Contains(stderr, "metrics left out") {
		t.Errorf("metrics with a broken monitor state = %q, %q, %v; want the backups", stdout, stderr, err)
	}

	// A file in the place of the directory: neither can be read.
	writeText(t, filepath.Join(dir, "backups"), "")

	stdout, _, err = run(t, "", "-c", path, metricsCommand)
	if err == nil || stdout != "" {
		t.Errorf("metrics with nothing to read = %q, %v; want a failure", stdout, err)
	}

	path, _ = metricsConfig(t, "")

	_, _, err = run(t, "", "-c", path, metricsCommand)
	if err == nil || !strings.Contains(err.Error(), "has not run") {
		t.Errorf("metrics without devices or monitor = %v; want a failure", err)
	}
}
