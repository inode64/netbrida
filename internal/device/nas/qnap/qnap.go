// Package qnap reads QNAP NAS through their SNMP agent: the system tables of NAS-MIB (systemInfo), which
// QTS has long published, with the disks and volumes; or, for a NAS whose entry has a password of its own,
// through the QTS web API. It only reads.
package qnap

import (
	"cmp"
	"context"
	"fmt"
	"strings"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/device/nas"
	"github.com/inode64/netbrida/internal/transport/snmpclient"
)

// systemInfo of NAS-MIB (.1.3.6.1.4.1.24681.1.2): scalars, and the disk and volume tables with their columns.
const (
	systemTemperature = ".1.3.6.1.4.1.24681.1.2.6.0"
	modelName         = ".1.3.6.1.4.1.24681.1.2.12.0"
	hdEntry           = ".1.3.6.1.4.1.24681.1.2.11.1"
	colHdDescr        = "2"
	colHdTemperature  = "3"
	colHdStatus       = "4"
	colHdModel        = "5"
	colHdCapacity     = "6"
	colHdSmart        = "7"
	volumeEntry       = ".1.3.6.1.4.1.24681.1.2.17.1"
	colVolumeDescr    = "2"
	colVolumeFS       = "3"
	colVolumeTotal    = "4"
	colVolumeFree     = "5"
	colVolumeStatus   = "6"
	hdReady           = "0"
	hdNoDisk          = "-5"
	hdInvalid         = "-6"
	hdReadWriteError  = "-9"
	// volumeReady starts the status of a volume that works; any other status is raised.
	volumeReady = "ready"
	missing     = "-"
)

// Specs returns the QNAP functions.
func Specs() []*action.Spec {
	return append([]*action.Spec{nas.StatusSpec(nas.QNAP, snmpclient.Open, Read, ReadWeb)}, webSpecs()...)
}

// Read reads the state of a QNAP NAS from its agent.
func Read(ctx context.Context, client snmpclient.Agent) (*nas.State, error) {
	variables, err := client.Get(ctx, modelName, systemTemperature)
	if err != nil {
		return nil, fmt.Errorf("by SNMP: %w", err)
	}

	values := map[string]string{}
	for _, variable := range variables {
		values["."+variable.OID] = strings.TrimSpace(variable.Text())
	}

	disks, err := nas.Table(ctx, client, hdEntry)
	if err != nil {
		return nil, err
	}

	volumes, err := nas.Table(ctx, client, volumeEntry)
	if err != nil {
		return nil, err
	}

	if len(values) == 0 && len(disks) == 0 && len(volumes) == 0 {
		return nil, fmt.Errorf("%w: NAS-MIB of QNAP", nas.ErrNoMIB)
	}

	state := &nas.State{
		Model: values[modelName], Serial: "", Firmware: "", System: nil, Volumes: nil, Disks: nil, Alarms: nil,
	}

	// QTS writes temperatures as text, such as "41 C/105 F".
	if values[systemTemperature] != "" {
		state.System = append(state.System, values[systemTemperature])
	}

	readVolumes(state, volumes)
	readDisks(state, disks)

	return state, nil
}

// readVolumes writes each volume with the state, file system and sizes QTS gives as text.
func readVolumes(state *nas.State, volumes snmpclient.Table) {
	for _, index := range volumes.Indexes("") {
		name := cmp.Or(volumes.Text(index, colVolumeDescr), "volume "+index)
		status := volumes.Text(index, colVolumeStatus)
		parts := []string{cmp.Or(status, missing)}

		if fs := volumes.Text(index, colVolumeFS); fs != "" {
			parts = append(parts, fs)
		}

		if free, total := volumes.Text(index, colVolumeFree), volumes.Text(index, colVolumeTotal); total != "" {
			parts = append(parts, cmp.Or(free, missing)+" free of "+total)
		}

		state.Volumes = append(state.Volumes, nas.Item{Name: name, State: strings.Join(parts, ", ")})

		if status != "" && !strings.HasPrefix(strings.ToLower(status), volumeReady) {
			state.Alarms = append(state.Alarms, name+" "+status)
		}
	}
}

// readDisks writes each disk bay that holds a disk, raising invalid disks and read or write errors.
func readDisks(state *nas.State, disks snmpclient.Table) {
	for _, index := range disks.Indexes("") {
		status := disks.Text(index, colHdStatus)
		if status == hdNoDisk {
			continue
		}

		name := cmp.Or(disks.Text(index, colHdDescr), "disk "+index)
		model := strings.TrimSpace(disks.Text(index, colHdModel) + " " + disks.Text(index, colHdCapacity))
		parts := []string{cmp.Or(model, missing), diskState(status)}

		if smart := disks.Text(index, colHdSmart); smart != "" {
			parts = append(parts, "SMART "+smart)
		}

		if temperature := disks.Text(index, colHdTemperature); temperature != "" {
			parts = append(parts, temperature)
		}

		state.Disks = append(state.Disks, nas.Item{Name: name, State: strings.Join(parts, ", ")})

		if status == hdInvalid || status == hdReadWriteError {
			state.Alarms = append(state.Alarms, name+" "+diskState(status))
		}

		if smart := disks.Text(index, colHdSmart); badHealth(smart) {
			state.Alarms = append(state.Alarms, name+" SMART "+smart)
		}
	}
}

// badHealth tells the SMART states QTS words for a disk that fails or is about to: only these raise an alarm,
// since the MIB lists none.
func badHealth(smart string) bool {
	return strings.EqualFold(smart, "abnormal") || strings.EqualFold(smart, "warning")
}

// diskState names the hdStatus of NAS-MIB.
func diskState(status string) string {
	return cmp.Or(map[string]string{
		"": missing, hdReady: "ready", "-4": "unknown", hdNoDisk: "no disk", hdInvalid: "invalid",
		hdReadWriteError: "read or write error",
	}[status], "state "+status)
}
