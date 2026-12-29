package network

import (
	"bytes"
	"cmp"
	"context"
	"encoding/hex"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/backups"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/transport/snmpclient"
)

// Where inventory reads model, serial and firmware: the TP-Link system information, the identity of an APC
// UPS (PowerNet-MIB), the DSM information of a Synology NAS, the first printer of Printer-MIB, the chassis
// of ENTITY-MIB, and else sysDescr.
const (
	tplinkHardware   = ".1.3.6.1.4.1.11863.6.1.1.5.0"
	tplinkSoftware   = ".1.3.6.1.4.1.11863.6.1.1.6.0"
	tplinkSerial     = ".1.3.6.1.4.1.11863.6.1.1.8.0"
	apcIdentModel    = ".1.3.6.1.4.1.318.1.1.1.1.1.1.0"
	apcIdentFirmware = ".1.3.6.1.4.1.318.1.1.1.1.2.1.0"
	apcIdentSerial   = ".1.3.6.1.4.1.318.1.1.1.1.2.3.0"
	synologyModel    = ".1.3.6.1.4.1.6574.1.5.1.0"
	synologySerial   = ".1.3.6.1.4.1.6574.1.5.2.0"
	synologyVersion  = ".1.3.6.1.4.1.6574.1.5.3.0"
	qnapModel        = ".1.3.6.1.4.1.24681.1.2.12.0"
	// The printer is device 1 of HOST-RESOURCES-MIB on the printers seen; hrDeviceDescr.1 is read as its
	// model only when prtGeneralSerialNumber.1 shows the agent is a printer's.
	printerModel  = ".1.3.6.1.2.1.25.3.2.1.3.1"
	printerSerial = ".1.3.6.1.2.1.43.5.1.1.17.1"
	entPhysical   = ".1.3.6.1.2.1.47.1.1.1.1"
	entClass      = entPhysical + ".5"
	entChassis    = "3"
	// Columns of entPhysicalTable.
	entSoftware = "10"
	entFirmware = "9"
	entSerial   = "11"
	entModel    = "13"
	// inventoryWidth cuts a sysDescr that serves as the model.
	inventoryWidth = 40
	backupLayout   = "2006-01-02 15:04"
)

// trailingVersion is a firmware version at the end of a sysDescr, as "WS6-DGS-1210-28P/F1 6.33.004".
var trailingVersion = regexp.MustCompile(`^(.+?)\s+v?(\d+(?:\.\d+)+\S*)$`)

func (f *functions) inventorySpec() *action.Spec {
	return spec("inventory", "List model, serial number and firmware of the devices by SNMP or UniFi Network, and the "+
		"date of the latest backup in the backups directory (with backup access). Reads the TP-Link system "+
		"information, PowerNet-MIB of APC cards, the DSM information of Synology NAS, the model of QNAP NAS, "+
		"the Printer-MIB of printers and the chassis of ENTITY-MIB, else sysDescr. A device whose agent "+
		"does not answer, such as a camera or a radio without SNMP, gets the model, serial and firmware its "+
		"uptime function shows, which logs in to it; one whose agent publishes no serial, such as a D-Link "+
		"DGS-1210 switch, gets the serial of its uptime. A dash is what neither gives.",
		f.inventory,
		slices.Concat(deviceSelection(), []action.Param{
			fleetParallel().param("Devices asked"),
			jsonParam(),
		})...,
	)
}

// identity is the inventory line of a device.
type identity struct {
	Name     string `json:"name"`
	Type     string `json:"type"`
	Model    string `json:"model"`
	Serial   string `json:"serial"`
	Firmware string `json:"firmware"`
	Backup   string `json:"backup"`
	Error    string `json:"error,omitempty"`
}

func (f *functions) inventory(ctx context.Context, req *action.Request) error {
	workers, err := fleetParallel().workers(req)
	if err != nil {
		return err
	}

	members, err := fleetMembers(req)
	if err != nil {
		return err
	}

	secret, err := selectedCommunity(req, members)
	if err != nil {
		return err
	}

	options := &snmpclient.Options{Community: secret, Timeout: fleetTimeout, Retries: 1, Port: 0}
	found := make([]identity, len(members))

	managed := uniFiReadings(ctx, req, members, "inventory")

	var finished atomic.Int64

	forEach(ctx, len(members), workers, func(index int) {
		item := members[index]
		if device, ok := managed[item.name]; ok {
			found[index] = device.identity()
		} else {
			host, _ := item.device.HostPort("")
			found[index] = identify(ctx, f.connect(host, options))
		}

		found[index].Name, found[index].Type = item.name, string(item.device.Type)
		found[index].Backup = latestBackup(req, item)

		req.Statusf("inventory: %d of %d devices", finished.Add(1), len(members))
	})

	if ctx.Err() != nil {
		return fmt.Errorf("inventory: %w", ctx.Err())
	}

	identifyByLogin(ctx, req, members, found, min(workers, eachMost))

	if ctx.Err() != nil {
		return fmt.Errorf("inventory: %w", ctx.Err())
	}

	return printInventory(req, found)
}

func printInventory(req *action.Request, found []identity) error {
	rows := make([][]string, 0, 1+len(found))
	rows = append(rows, []string{headDevice, headType, "MODEL", "SERIAL", "FIRMWARE", "BACKUP"})

	for _, item := range found {
		model := item.Model
		if item.Error != "" {
			model = "no answer: " + item.Error
		}

		rows = append(rows, []string{
			item.Name, item.Type, cmp.Or(model, noValue), cmp.Or(item.Serial, noValue),
			cmp.Or(item.Firmware, noValue), item.Backup,
		})
	}

	return printReport(req, map[string]any{paramDevices: found}, rows)
}

// identifyByLogin completes from what the uptime function of their family shows, a few at a time as it logs in,
// the devices whose agent did not answer, which take model, serial and firmware, and those whose agent gave no
// serial, which take only that. A device without uptime, or whose uptime fails or shows none of them, keeps
// what SNMP gave.
func identifyByLogin(ctx context.Context, req *action.Request, members []member, found []identity, workers int) {
	incomplete := make([]member, 0, len(found))
	places := make([]int, 0, len(found))

	for index, item := range found {
		if members[index].device.Type != config.KindUniFi && (item.Error != "" || item.Serial == "") {
			incomplete = append(incomplete, members[index])
			places = append(places, index)
		}
	}

	if len(incomplete) == 0 {
		return
	}

	for position, outcome := range runEach(ctx, req, incomplete, workers, uniform.Uptime, action.NewArgs()) {
		fields := map[string]string{}

		for line := range strings.Lines(outcome.output) {
			label, value, ok := strings.Cut(strings.TrimSpace(line), ": ")
			if ok {
				fields[label] = value
			}
		}

		item := &found[places[position]]

		switch {
		case outcome.err != nil:
		case item.Error == "":
			item.Serial = fields["serial"]
		case fields["model"] != "" || fields["serial"] != "" || fields["firmware"] != "":
			item.Model, item.Serial, item.Firmware, item.Error = fields["model"], fields["serial"], fields["firmware"], ""
		}
	}
}

// latestBackup is the time of the newest backup of the device, for a caller with backup access.
func latestBackup(req *action.Request, item member) string {
	if !req.Allows(item.device, config.LevelBackup) {
		return noValue
	}

	files, stamp, err := backups.Latest(req.Backups(), item.name)

	switch {
	case err != nil:
		return err.Error()
	case len(files) == 0:
		return "none"
	default:
		return stamp.Format(backupLayout)
	}
}

// identify reads model, serial and firmware, from the most precise source the agent answers.
func identify(ctx context.Context, client snmpclient.Agent) identity {
	found := identity{Name: "", Type: "", Model: "", Serial: "", Firmware: "", Backup: "", Error: ""}

	variables, err := client.Get(ctx, tplinkHardware, tplinkSoftware, tplinkSerial, apcIdentModel,
		apcIdentFirmware, apcIdentSerial, synologyModel, synologySerial, synologyVersion, qnapModel, printerModel,
		printerSerial, sysDescr)
	if err != nil {
		found.Error = err.Error()

		return found
	}

	values := map[string]string{}
	for _, variable := range variables {
		values["."+variable.OID] = strings.TrimSpace(variable.Text())

		if "."+variable.OID == sysDescr {
			values[sysDescr] = firstLine(variable)
		}
	}

	if values[printerSerial] == "" {
		values[printerModel] = ""
	}

	chassis := entityChassis(ctx, client)
	model, version := describedModel(values[sysDescr])

	// TP-Link gives its model with the hardware version, as "SG2210MP 4.20".
	hardware, _, _ := strings.Cut(values[tplinkHardware], " ")

	found.Model = cmp.Or(hardware, values[apcIdentModel], values[synologyModel], values[qnapModel],
		values[printerModel], chassis[entModel], model)
	found.Serial = cmp.Or(values[tplinkSerial], values[apcIdentSerial], values[synologySerial],
		values[printerSerial], chassis[entSerial])
	found.Firmware = cmp.Or(values[tplinkSoftware], values[apcIdentFirmware], values[synologyVersion],
		chassis[entSoftware], chassis[entFirmware], version)

	return found
}

// entityChassis reads the columns of the first chassis of ENTITY-MIB; empty when the agent has none.
func entityChassis(ctx context.Context, client snmpclient.Agent) map[string]string {
	classes, err := column(ctx, client, entClass)
	if err != nil {
		return nil
	}

	var indexes []int

	for index, class := range classes {
		number, convErr := strconv.Atoi(index)
		if convErr == nil && class == entChassis {
			indexes = append(indexes, number)
		}
	}

	if len(indexes) == 0 {
		return nil
	}

	index := strconv.Itoa(slices.Min(indexes))
	columns := []string{entModel, entSerial, entSoftware, entFirmware}
	oids := make([]string, 0, len(columns))

	for _, name := range columns {
		oids = append(oids, entPhysical+"."+name+"."+index)
	}

	variables, err := client.Get(ctx, oids...)
	if err != nil {
		return nil
	}

	found := map[string]string{}

	for _, variable := range variables {
		for _, name := range columns {
			if variable.OID == strings.TrimPrefix(entPhysical, ".")+"."+name+"."+index {
				found[name] = strings.TrimSpace(variable.Text())
			}
		}
	}

	return found
}

// firstLine is the first line of a text, which Text joins with the next ones.
func firstLine(variable snmpclient.Variable) string {
	line, _, _ := bytes.Cut(bytes.TrimSpace(variable.Bytes()), []byte("\n"))
	variable.Type, variable.Value = snmpclient.TagHexString, hex.EncodeToString(line)

	return variable.Text()
}

// describedModel reads a sysDescr as a model, and a firmware version when it ends in one.
func describedModel(description string) (string, string) {
	model, version := description, ""

	if match := trailingVersion.FindStringSubmatch(description); match != nil {
		model, version = match[1], match[2]
	}

	if runes := []rune(model); len(runes) > inventoryWidth {
		model = string(runes[:inventoryWidth])
	}

	return model, version
}
