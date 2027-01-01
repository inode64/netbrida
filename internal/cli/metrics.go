package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/backups"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/metrics"
	"github.com/inode64/netbrida/internal/monitor"
)

// metricsLimit is how long the metrics may take: whoever collects them does so every minute or so.
const metricsLimit = 10 * time.Second

var errNoMetrics = errors.New("no metrics: netbrida monitor has not run and no device takes backups")

// metrics prints what this host keeps, without contacting any device. What cannot be read is left out, and told
// on the standard error.
func (c *command) metrics(ctx context.Context, cfg *config.Config) error {
	_, err := parseArgs(nil, c.args[1:], c.streams.Stdin)
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(ctx, metricsLimit)
	defer cancel()

	kept, monitorErr := monitor.Metrics(action.StateDir(cfg))
	copies, backupsErr := c.backupMetrics(ctx, cfg)
	text := metrics.Text(slices.Concat(kept, copies))

	err = errors.Join(monitorErr, backupsErr)
	if text == "" {
		if err == nil {
			err = errNoMetrics
		}

		return err
	}

	if err != nil {
		_, _ = fmt.Fprintf(c.streams.Stderr, "netbrida: metrics left out: %v\n", err) //nolint:errcheck // Best effort.
	}

	_, err = io.WriteString(c.streams.Stdout, text)
	if err != nil {
		return fmt.Errorf("write metrics: %w", err)
	}

	return nil
}

// backupMetrics tells when the latest backup of each device that takes them was made.
func (c *command) backupMetrics(ctx context.Context, cfg *config.Config) ([]*metrics.Gauge, error) {
	latest := metrics.NewGauge("netbrida_backup_last_timestamp_seconds",
		"When the latest backup of the device was made, as Unix time, 0 when it has none.", "device")
	lookup := backups.NewLookup(action.BackupsDir(cfg))

	for _, name := range cfg.Names() {
		if ctx.Err() != nil {
			return nil, fmt.Errorf("backups: %w", ctx.Err())
		}

		device, err := cfg.Device(name)
		if err != nil {
			return nil, err
		}

		families := c.catalog.Implementers(device.Type, uniform.Backup)
		if device.Disabled || len(families) == 0 || device.Family != "" && !slices.Contains(families, device.Family) {
			continue
		}

		files, stamp, err := lookup(name)
		if err != nil {
			return nil, err
		}

		// A phone without a family may turn out to be one that takes no backups.
		if len(files) == 0 && device.Family == "" && device.Type == config.KindPhone {
			continue
		}

		latest.Set(metrics.Seconds(stamp), name)
	}

	return []*metrics.Gauge{latest}, nil
}
