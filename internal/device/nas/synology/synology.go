// Package synology reads Synology NAS through their SNMP agent: SYNOLOGY-SYSTEM-MIB for the system and
// DSM, SYNOLOGY-DISK-MIB for the disks and SYNOLOGY-RAID-MIB for the volumes and storage pools. It only
// reads.
package synology

import (
	"cmp"
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/device/nas"
	"github.com/inode64/netbrida/internal/transport/snmpclient"
)

// SYNOLOGY-SYSTEM-MIB scalars (.1.3.6.1.4.1.6574.1).
const (
	systemStatus     = ".1.3.6.1.4.1.6574.1.1.0"
	temperature      = ".1.3.6.1.4.1.6574.1.2.0"
	powerStatus      = ".1.3.6.1.4.1.6574.1.3.0"
	systemFanStatus  = ".1.3.6.1.4.1.6574.1.4.1.0"
	cpuFanStatus     = ".1.3.6.1.4.1.6574.1.4.2.0"
	modelName        = ".1.3.6.1.4.1.6574.1.5.1.0"
	serialNumber     = ".1.3.6.1.4.1.6574.1.5.2.0"
	version          = ".1.3.6.1.4.1.6574.1.5.3.0"
	upgradeAvailable = ".1.3.6.1.4.1.6574.1.5.4.0"
)

// diskEntry of SYNOLOGY-DISK-MIB and raidEntry of SYNOLOGY-RAID-MIB, with their columns.
const (
	diskEntry      = ".1.3.6.1.4.1.6574.2.1.1"
	colDiskID      = "2"
	colDiskModel   = "3"
	colDiskStatus  = "5"
	colDiskTemp    = "6"
	colDiskHealth  = "13"
	raidEntry      = ".1.3.6.1.4.1.6574.3.1.1"
	colRaidName    = "2"
	colRaidStatus  = "3"
	colRaidFree    = "4"
	colRaidTotal   = "5"
	statusNormal   = "1"
	statusFailed   = "2"
	upgradeReady   = "1"
	raidDegraded   = "11"
	raidCrashed    = "12"
	diskPartitions = "4"
	diskCrashed    = "5"
	healthNormal   = "1"
	celsius        = " °C"
	missing        = "-"
	normal         = "normal"
)

// Specs returns the Synology functions.
func Specs() []*action.Spec {
	return []*action.Spec{nas.StatusSpec(nas.Synology, snmpclient.Open, Read, nil)}
}

// Read reads the state of a Synology NAS from its agent.
func Read(ctx context.Context, client snmpclient.Agent) (*nas.State, error) {
	variables, err := client.Get(ctx, systemStatus, temperature, powerStatus, systemFanStatus, cpuFanStatus,
		modelName, serialNumber, version, upgradeAvailable)
	if err != nil {
		return nil, fmt.Errorf("by SNMP: %w", err)
	}

	values := map[string]string{}
	for _, variable := range variables {
		values["."+variable.OID] = strings.TrimSpace(variable.Text())
	}

	if len(values) == 0 {
		return nil, fmt.Errorf("%w: SYNOLOGY-SYSTEM-MIB", nas.ErrNoMIB)
	}

	state := &nas.State{
		Model: values[modelName], Serial: values[serialNumber], Firmware: values[version],
		System: nil, Volumes: nil, Disks: nil, Alarms: nil,
	}

	if values[upgradeAvailable] == upgradeReady {
		state.Firmware += " (update available)"
	}

	system(state, values)

	raids, err := nas.Table(ctx, client, raidEntry)
	if err != nil {
		return nil, err
	}

	volumes(state, raids)

	disks, err := nas.Table(ctx, client, diskEntry)
	if err != nil {
		return nil, err
	}

	drives(state, disks)

	return state, nil
}

// system writes the general state and raises its failures.
func system(state *nas.State, values map[string]string) {
	if status := values[systemStatus]; status != "" {
		state.System = append(state.System, condition(status))
		if status == statusFailed {
			state.Alarms = append(state.Alarms, "system failed (a volume has crashed)")
		}
	}

	if values[temperature] != "" {
		state.System = append(state.System, values[temperature]+celsius)
	}

	for _, part := range []struct{ oid, name string }{
		{powerStatus, "power"}, {systemFanStatus, "system fan"}, {cpuFanStatus, "CPU fan"},
	} {
		status := values[part.oid]
		if status == "" {
			continue
		}

		state.System = append(state.System, part.name+" "+condition(status))
		if status == statusFailed {
			state.Alarms = append(state.Alarms, part.name+" failed")
		}
	}
}

// condition names the Normal(1) and Failed(2) of SYNOLOGY-SYSTEM-MIB.
func condition(status string) string {
	return cmp.Or(map[string]string{statusNormal: normal, statusFailed: "failed"}[status], "state "+status)
}

// volumes writes each volume, storage pool or cache of SYNOLOGY-RAID-MIB with its space.
func volumes(state *nas.State, raids snmpclient.Table) {
	for _, index := range raids.Indexes("") {
		name := cmp.Or(raids.Text(index, colRaidName), "volume "+index)
		status := raids.Text(index, colRaidStatus)
		text := raidState(status)

		free, freeErr := strconv.ParseUint(raids.Text(index, colRaidFree), 10, 64)
		total, totalErr := strconv.ParseUint(raids.Text(index, colRaidTotal), 10, 64)

		if freeErr == nil && totalErr == nil && total > 0 {
			text += ", " + nas.Size(free) + " free of " + nas.Size(total)
		}

		state.Volumes = append(state.Volumes, nas.Item{Name: name, State: text})

		if status == raidDegraded || status == raidCrashed {
			state.Alarms = append(state.Alarms, name+" "+raidState(status))
		}
	}
}

// raidState names the states of raidStatus: 1 is normal, 11 and 12 failures, the others work in progress.
func raidState(status string) string {
	return cmp.Or(map[string]string{
		"": missing, statusNormal: normal, "2": "repairing", "3": "migrating", "4": "expanding", "5": "deleting",
		"6": "creating", "7": "syncing", "8": "checking parity", "9": "assembling", "10": "canceling",
		raidDegraded: "degraded", raidCrashed: "crashed", "13": "scrubbing data",
	}[status], "state "+status)
}

// drives writes each disk with model, state and temperature, raising damaged disks and bad health.
func drives(state *nas.State, disks snmpclient.Table) {
	for _, index := range disks.Indexes("") {
		name := cmp.Or(disks.Text(index, colDiskID), "disk "+index)
		status := disks.Text(index, colDiskStatus)
		health := disks.Text(index, colDiskHealth)

		parts := []string{cmp.Or(disks.Text(index, colDiskModel), missing), diskState(status)}

		// diskHealthStatus exists from DSM 7.1 on; earlier agents leave it out.
		if health != "" && health != healthNormal {
			parts = append(parts, "health "+healthState(health))
			state.Alarms = append(state.Alarms, name+" health "+healthState(health))
		}

		if celsiusValue := disks.Text(index, colDiskTemp); celsiusValue != "" {
			parts = append(parts, celsiusValue+celsius)
		}

		state.Disks = append(state.Disks, nas.Item{Name: name, State: strings.Join(parts, ", ")})

		if status == diskPartitions || status == diskCrashed {
			state.Alarms = append(state.Alarms, name+" "+diskState(status))
		}
	}
}

func diskState(status string) string {
	return cmp.Or(map[string]string{
		"": missing, statusNormal: normal, "2": "initialized", "3": "not initialized",
		diskPartitions: "system partitions failed", diskCrashed: "crashed",
	}[status], "state "+status)
}

func healthState(health string) string {
	return cmp.Or(map[string]string{
		healthNormal: normal, "2": "warning", "3": "critical", "4": "failing",
	}[health], health)
}
