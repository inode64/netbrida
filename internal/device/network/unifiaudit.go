package network

import (
	"context"
	"fmt"

	"github.com/inode64/netbrida/internal/action"
)

const (
	auditUniFi       = "unifi-audit"
	kindUniFiOffline = "unifi-offline"
	kindUniFiUpdate  = "unifi-update"
)

func (f *functions) uniFiAuditSpec() *action.Spec {
	return spec(auditUniFi, "Report offline or isolated UniFi devices as alerts and firmware updates as warnings. "+
		"Only reads configured devices you can read. A missing device or an unavailable controller leaves the "+
		"device unanswered.", f.uniFiAudit, append(reportParams(), warningsParam())...)
}

func (f *functions) uniFiAudit(ctx context.Context, req *action.Request) error {
	members, err := fleetMembers(req)
	if err != nil {
		return err
	}

	readings := uniFiReadings(ctx, req, members, auditUniFi)
	if len(readings) == 0 {
		return fmt.Errorf("%w: no UniFi device is available", action.ErrArguments)
	}

	if ctx.Err() != nil {
		return fmt.Errorf("unifi-audit: %w", ctx.Err())
	}

	notes := &noter{req: req, notes: []string{}}

	var (
		found      []finding
		unanswered []string
	)

	now := f.now()

	for _, item := range members {
		reading, ok := readings[item.name]
		if !ok {
			continue
		}

		dev := reading.dev
		if dev == nil || reading.err != nil || dev.State == "UNKNOWN" {
			unanswered = append(unanswered, item.name)
			notes.notef("%s: %s", item.name, reading.problem())

			continue
		}

		entry := finding{
			At: now, Where: item.name, Severity: severityAlert, Kind: kindUniFiOffline, Detail: dev.State,
			IP: "", MAC: "", Interface: "", Previous: "",
		}
		if unavailable(dev.State) {
			found = append(found, entry)
		}

		if dev.Upgrade {
			entry.Severity, entry.Kind, entry.Detail = severityWarning, kindUniFiUpdate, "firmware update available"
			found = append(found, entry)
		}
	}

	report := f.settle(auditUniFi, found, unanswered)

	return report.finish(ctx, req, &report, notes, nil, "")
}
