package monitor

import (
	"maps"
	"path/filepath"
	"slices"

	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/metrics"
)

// Metrics are those of what the monitor keeps in the state directory dir; none while it has not run.
func Metrics(dir string) ([]*metrics.Gauge, error) {
	// As monitor-events does, without the lock the monitor holds.
	kept, err := loadState(filepath.Join(dir, stateFile), false)
	if err != nil || kept.Updated.IsZero() {
		return nil, err
	}

	saved := metrics.NewGauge("netbrida_monitor_last_save_timestamp_seconds",
		"When netbrida monitor last saved its state, as Unix time.")
	period := metrics.NewGauge("netbrida_monitor_period_seconds", "How often netbrida monitor runs the LAN audits.")

	saved.Set(metrics.Seconds(kept.Updated))
	period.Set(kept.EverySeconds)

	return slices.Concat([]*metrics.Gauge{saved, period}, kept.auditMetrics(), kept.channelMetrics()), nil
}

func (s *state) auditMetrics() []*metrics.Gauge {
	const audit, severity = "audit", "severity"

	started := metrics.NewGauge("netbrida_audit_last_run_timestamp_seconds",
		"When the last run of the audit started, as Unix time.", audit)
	lasted := metrics.NewGauge("netbrida_audit_last_run_duration_seconds",
		"How long the last run of the audit took.", audit)
	failed := metrics.NewGauge("netbrida_audit_failed_runs",
		"Runs of the audit that failed in a row, 0 when the last one worked.", audit)
	found := metrics.NewGauge("netbrida_audit_findings",
		"Problems the last run of the audit found, missing when it failed.", audit, severity)
	unanswered := metrics.NewGauge("netbrida_audit_unanswered_devices",
		"Devices that did not answer the last run of the audit, missing when it failed.", audit)
	open := metrics.NewGauge("netbrida_open_problems", "Problems of the audit that last.", audit, severity)

	// The names of the program and not those of the file, so the labels stay bounded.
	for _, name := range audits() {
		last := s.Runs[name]
		if last == nil {
			continue
		}

		started.Set(metrics.Seconds(last.Started), name)
		lasted.Set(last.Seconds, name)
		failed.Set(float64(last.Failures), name)

		if last.Failures == 0 {
			found.Set(float64(last.Alerts), name, config.SeverityAlert)
			found.Set(float64(last.Warnings), name, config.SeverityWarning)
			unanswered.Set(float64(len(last.Unanswered)), name)
		}

		if tracked(name) {
			open.Set(s.lasting(name, config.SeverityAlert), name, config.SeverityAlert)
			open.Set(s.lasting(name, config.SeverityWarning), name, config.SeverityWarning)
		}
	}

	return []*metrics.Gauge{started, lasted, failed, found, unanswered, open}
}

// lasting counts the open problems of audit with severity.
func (s *state) lasting(audit, severity string) float64 {
	count := 0

	for _, open := range s.Open {
		if open.Audit == audit && open.Finding.Severity == severity {
			count++
		}
	}

	return float64(count)
}

func (s *state) channelMetrics() []*metrics.Gauge {
	const channel = "channel"

	waiting := metrics.NewGauge("netbrida_channel_waiting_notices", "Notices the channel has yet to deliver.", channel)
	failed := metrics.NewGauge("netbrida_channel_failed_deliveries",
		"Deliveries of the channel that failed in a row, 0 when the last one worked.", channel)

	for _, name := range slices.Sorted(maps.Keys(s.Channels)) {
		if box := s.Channels[name]; box != nil {
			waiting.Set(float64(len(box.Pending)), name)
			failed.Set(float64(box.Failures), name)
		}
	}

	return []*metrics.Gauge{waiting, failed}
}
