// Package printermib reads printers through their SNMP agent: the standard Printer-MIB (RFC 3805) and the
// printer rows of HOST-RESOURCES-MIB, which printers of every brand publish. It only reads.
package printermib

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/printer"
	"github.com/inode64/netbrida/internal/transport/snmpclient"
)

// HOST-RESOURCES-MIB: the printer table and the device table, indexed by the hrDeviceIndex of the printer.
const (
	hrPrinterEntry = ".1.3.6.1.2.1.25.3.5.1"
	hrDeviceDescr  = ".1.3.6.1.2.1.25.3.2.1.3"
	hrDeviceStatus = ".1.3.6.1.2.1.25.3.2.1.5"
)

// Printer-MIB tables, indexed by the hrDeviceIndex of the printer and then by row.
const (
	prtSerial    = ".1.3.6.1.2.1.43.5.1.1.17"
	prtInput     = ".1.3.6.1.2.1.43.8.2.1"
	prtMarker    = ".1.3.6.1.2.1.43.10.2.1"
	prtSupplies  = ".1.3.6.1.2.1.43.11.1.1"
	prtColorants = ".1.3.6.1.2.1.43.12.1.1"
	prtDisplay   = ".1.3.6.1.2.1.43.16.5.1"
	prtAlerts    = ".1.3.6.1.2.1.43.18.1.1"
)

// Columns of those tables.
const (
	colPrinterStatus     = "1"
	colPrinterErrors     = "2"
	colInputName         = "13"
	colInputDescription  = "18"
	colMarkerUnit        = "3"
	colMarkerCount       = "4"
	colSupplyColorant    = "3"
	colSupplyClass       = "4"
	colSupplyDescription = "6"
	colSupplyCapacity    = "8"
	colSupplyLevel       = "9"
	colColorantValue     = "4"
	colDisplayText       = "2"
	colAlertSeverity     = "2"
	colAlertGroup        = "4"
	colAlertGroupIndex   = "5"
	colAlertCode         = "7"
	colAlertDescription  = "8"
)

const (
	// classReceptacle is a supply that fills up, such as waste toner: its level is the space left.
	classReceptacle = "4"
	// levelSomeLeft is the level of a supply that reports only that it is not empty (or not full).
	levelSomeLeft    = -3
	groupInput       = "8"
	groupSupplies    = "11"
	groupColorant    = "12"
	severityCritical = "3"
	percent          = 100
	bitsPerByte      = 8
	firstBit         = 0x80
	statusTimeout    = 5 * time.Second
	missing          = "-"
	unknown          = "unknown"
	// defaultDevice is the hrDeviceIndex of the printer when the agent has no hrPrinterTable.
	defaultDevice = "1"
)

var errNoPrinterMIB = errors.New("the SNMP agent publishes neither Printer-MIB nor the printer of " +
	"HOST-RESOURCES-MIB")

// monitor reads the state of the printer by SNMP.
type monitor struct {
	connect snmpclient.Connect
}

func families() []string { return []string{printer.PrinterMIB, printer.Kyocera} }

// Specs returns the printer functions.
func Specs() []*action.Spec {
	return []*action.Spec{{
		Run: (&monitor{connect: snmpclient.Open}).status, Kind: config.KindPrinter, Name: "status",
		Families: families(), Change: nil, Level: config.LevelRead, Params: nil,
		Summary: "Show the state of the printer by SNMP, read only: model and serial, whether it is idle or " +
			"printing, the text of its display, its page counter, the level of each toner, ink or waste " +
			"container, the errors it detects and its active alerts (those that only inform, such as a power " +
			"up or the fuser warming up, are left out), from the Printer-MIB and HOST-RESOURCES-MIB that " +
			"printers of every brand publish. A Sharp printer whose entry has a password of its own is read " +
			"instead through its web over HTTPS: model, serial number, firmware, its identification and " +
			"current state, toner and paper trays, and the total counters, as the printer words them.",
	}}
}

// Status reads the state of the printer by SNMP, as the status function of the printer-mib family does.
func Status(ctx context.Context, req *action.Request) error {
	return (&monitor{connect: snmpclient.Open}).status(ctx, req)
}

func (m *monitor) status(ctx context.Context, req *action.Request) error {
	community, err := req.SNMPCommunity()
	if err != nil {
		return err
	}

	client := m.connect(req.Address(), &snmpclient.Options{
		Community: community, Timeout: statusTimeout, Retries: 1, Port: 0,
	})

	state, err := read(ctx, client)
	if err != nil {
		return err
	}

	printStatus(req, state)

	return nil
}

// reading is what status shows, each field already written for the reader.
type reading struct {
	model, serial, state, display string
	counters, errors, alerts      []string
	// supplies are name and level of each supply.
	supplies [][2]string
}

// printerTables are the Printer-MIB tables status reads, by root.
type printerTables map[string]snmpclient.Table

func read(ctx context.Context, client snmpclient.Agent) (*reading, error) {
	printers, err := readTable(ctx, client, hrPrinterEntry)
	if err != nil {
		return nil, err
	}

	device := defaultDevice
	if indexes := printers.Indexes(""); len(indexes) > 0 {
		device = indexes[0]
	}

	variables, err := client.Get(ctx, hrDeviceDescr+"."+device, hrDeviceStatus+"."+device, prtSerial+"."+device)
	if err != nil {
		return nil, fmt.Errorf("by SNMP: %w", err)
	}

	values := map[string]string{}
	for _, variable := range variables {
		values["."+variable.OID] = strings.TrimSpace(variable.Text())
	}

	tables := printerTables{}
	for _, root := range []string{prtInput, prtMarker, prtSupplies, prtColorants, prtDisplay, prtAlerts} {
		tables[root], err = readTable(ctx, client, root)
		if err != nil {
			return nil, err
		}
	}

	if len(printers) == 0 && len(tables[prtSupplies]) == 0 && len(tables[prtMarker]) == 0 {
		return nil, errNoPrinterMIB
	}

	// Without its column nothing tells whether there is one.
	faults := []string{missing}
	if state, told := printers[device][colPrinterErrors]; told {
		faults = detected(state.Bytes())
	}

	return &reading{
		model: values[hrDeviceDescr+"."+device], serial: values[prtSerial+"."+device],
		state:    printerState(printers.Text(device, colPrinterStatus), values[hrDeviceStatus+"."+device]),
		display:  strings.Join(tables.column(prtDisplay, device, colDisplayText), " / "),
		counters: tables.counters(device), errors: faults,
		alerts: tables.alerts(device), supplies: tables.supplies(device),
	}, nil
}

func readTable(ctx context.Context, client snmpclient.Walker, entry string) (snmpclient.Table, error) {
	rows, err := snmpclient.ReadTable(ctx, client, entry)
	if err != nil {
		return nil, fmt.Errorf("by SNMP: %w", err)
	}

	return rows, nil
}

func printerState(printing, device string) string {
	state := cmp.Or(map[string]string{
		"1": "other", "2": unknown, "3": "idle", "4": "printing", "5": "warming up",
	}[printing], missing)

	devices := map[string]string{"1": unknown, "2": "running", "3": "warning", "4": "testing", "5": "down"}
	if name := devices[device]; name != "" {
		state += "; device " + name
	}

	return state
}

// detected names the bits of hrPrinterDetectedErrorState, the first bit being the highest of the first byte.
func detected(data []byte) []string {
	var found []string

	for bit, name := range []string{
		"low paper", "no paper", "low toner", "no toner", "door open", "jammed", "offline", "service requested",
		"input tray missing", "output tray missing", "marker supply missing", "output near full", "output full",
		"input tray empty", "preventive maintenance overdue",
	} {
		if bit/bitsPerByte < len(data) && data[bit/bitsPerByte]&(firstBit>>(bit%bitsPerByte)) != 0 {
			found = append(found, name)
		}
	}

	return found
}

// column is the non-empty text of a column in the rows of the printer.
func (t printerTables) column(root, device, column string) []string {
	var found []string

	for _, index := range t[root].Indexes(device) {
		if value := t[root].Text(index, column); value != "" {
			found = append(found, value)
		}
	}

	return found
}

// counters are the life counts of the markers with their unit, such as "96333 impressions".
func (t printerTables) counters(device string) []string {
	units := map[string]string{
		"3": "ten-thousandths of an inch", "4": "micrometres", "5": "characters", "6": "lines",
		"7": "impressions", "8": "sheets", "9": "dot rows", "11": "hours", "16": "feet", "17": "metres",
	}

	var found []string

	for _, index := range t[prtMarker].Indexes(device) {
		count := t[prtMarker].Text(index, colMarkerCount)
		if count == "" {
			continue
		}

		// A printer with several markers, such as a plotter, may repeat the same count on each.
		unit := t[prtMarker].Text(index, colMarkerUnit)
		if counter := count + " " + cmp.Or(units[unit], "units of type "+unit); !slices.Contains(found, counter) {
			found = append(found, counter)
		}
	}

	return found
}

// supplyName is the description of a supply with its colour, which some printers leave out of it.
func (t printerTables) supplyName(index string) string {
	description := t[prtSupplies].Text(index, colSupplyDescription)
	device, _, _ := strings.Cut(index, ".")
	colorant := t[prtColorants].Text(device+"."+t[prtSupplies].Text(index, colSupplyColorant), colColorantValue)

	switch {
	case description == "":
		return cmp.Or(colorant, "supply "+index)
	case colorant == "" || strings.Contains(squeezed(description), squeezed(colorant)):
		return description
	default:
		return description + " (" + colorant + ")"
	}
}

// squeezed is text in lowercase without spaces, so that "Matte black" holds the colorant "matteBlack".
func squeezed(text string) string {
	return strings.ToLower(strings.Join(strings.Fields(text), ""))
}

func (t printerTables) supplies(device string) [][2]string {
	indexes := t[prtSupplies].Indexes(device)
	found := make([][2]string, 0, len(indexes))

	for _, index := range indexes {
		level, levelErr := strconv.Atoi(t[prtSupplies].Text(index, colSupplyLevel))
		capacity, capacityErr := strconv.Atoi(t[prtSupplies].Text(index, colSupplyCapacity))
		receptacle := t[prtSupplies].Text(index, colSupplyClass) == classReceptacle

		value := unknown

		switch {
		case levelErr != nil:
		case level >= 0 && capacityErr == nil && capacity > 0:
			value = strconv.Itoa(level*percent/capacity) + "%"
			if receptacle {
				value += " free"
			}
		case level == levelSomeLeft && receptacle:
			value = "not full"
		case level == levelSomeLeft:
			value = "some left"
		case level >= 0:
			value = "level " + strconv.Itoa(level)
		}

		found = append(found, [2]string{t.supplyName(index), value})
	}

	return found
}

// alerts are the active critical and warning alerts that call for someone, with what they are about.
func (t printerTables) alerts(device string) []string {
	var found []string

	for _, index := range t[prtAlerts].Indexes(device) {
		severity := t[prtAlerts].Text(index, colAlertSeverity)
		code, err := strconv.Atoi(t[prtAlerts].Text(index, colAlertCode))

		// Severity 3 is critical, 4 warning and 5 a warning that clears itself; 1 is other.
		if err != nil || !slices.Contains([]string{severityCritical, "4", "5"}, severity) || informational(code) {
			continue
		}

		description := t[prtAlerts].Text(index, colAlertDescription)

		alert := alertName(code)
		switch {
		case alert == "":
			alert = cmp.Or(description, "alert code "+strconv.Itoa(code))
		case description != "":
			alert += " (" + description + ")"
		}

		subject := t.subject(
			device,
			t[prtAlerts].Text(index, colAlertGroup),
			t[prtAlerts].Text(index, colAlertGroupIndex),
		)
		if subject != "" {
			alert += ": " + subject
		}

		if severity == severityCritical {
			alert += ", critical"
		}

		if !slices.Contains(found, alert) {
			found = append(found, alert)
		}
	}

	return found
}

// subject names the tray, supply or colour an alert is about.
func (t printerTables) subject(device, group, index string) string {
	row := device + "." + index

	switch group {
	case groupInput:
		return cmp.Or(t[prtInput].Text(row, colInputDescription), t[prtInput].Text(row, colInputName))
	case groupSupplies:
		if _, found := t[prtSupplies][row]; found {
			return t.supplyName(row)
		}
	case groupColorant:
		return t[prtColorants].Text(row, colColorantValue)
	}

	return ""
}

// informational are the alert codes that report events rather than ask for someone: closing a cover, power
// up, a reset, the printer ready, power saving and the fuser warming up, which Kyocera keeps listed.
func informational(code int) bool {
	return slices.Contains([]int{
		4, 6, 7, 19, 20, 23, 24, 502, 503, 504, 505, 506, 507, 1001, 1005, 1019,
		1027, 1801,
	}, code)
}

// alertName names the alert codes of IANA-PRINTER-MIB that people act on; the subunit codes (below 100)
// take their meaning from the group and subject of the alert.
func alertName(code int) string {
	return map[int]string{
		3: "cover open", 5: "interlock open", 8: "jam", 9: "missing", 10: "life almost over",
		11: "life over", 12: "almost empty", 13: "empty", 14: "almost full", 15: "full", 16: "near limit",
		17: "at limit", 18: "opened", 21: "turned off", 22: "offline", 26: "removed", 29: "recoverable failure",
		30: "unrecoverable failure", 31: "recoverable storage error", 32: "unrecoverable storage error",
		33: "motor failure", 34: "memory exhausted", 35: "under temperature", 36: "over temperature",
		37: "timing failure", 38: "thermistor failure", 501: "door open", 801: "input tray missing",
		807: "paper low", 808: "paper empty", 809: "media change requested", 810: "manual feed requested",
		811: "input tray position failure", 812: "input tray elevation failure",
		813: "cannot feed the size selected", 814: "input tray feed error", 815: "input tray jam",
		816: "input tray failure", 901: "output tray missing", 902: "output tray almost full",
		903: "output tray full", 906: "output tray jam", 907: "output tray failure",
		1002: "fuser over temperature", 1003: "fuser timing failure", 1004: "fuser thermistor failure",
		1101: "toner empty", 1102: "ink empty", 1103: "ribbon empty", 1104: "toner almost empty",
		1105: "ink almost empty", 1106: "ribbon almost empty", 1107: "waste toner almost full",
		1108: "waste ink almost full", 1109: "waste toner full", 1110: "waste ink full",
		1111: "drum life almost over", 1112: "drum life over", 1113: "developer almost empty",
		1114: "developer empty", 1115: "toner cartridge missing", 1122: "supply almost empty",
		1123: "supply empty", 1124: "supply missing", 1125: "waste almost full", 1126: "waste full",
		1130: "toner missing", 1131: "supply failure", 1301: "media path tray missing", 1306: "paper jam",
		1311: "paper feed error", 1312: "paper jam at the input", 1322: "paper jam at the output",
		1323: "output full",
	}[code]
}

func printStatus(req *action.Request, state *reading) {
	heading := cmp.Or(state.model, "printer")
	if state.serial != "" {
		heading += ", serial " + state.serial
	}

	req.Printf("%s: %s", req.Name, heading)
	req.Printf("  state:    %s", state.state)

	if state.display != "" {
		req.Printf("  display:  %s", state.display)
	}

	req.Printf("  counter:  %s", cmp.Or(strings.Join(state.counters, ", "), missing))

	if len(state.supplies) == 0 {
		req.Printf("  supplies: %s", missing)
	} else {
		req.Printf("  supplies:")
	}

	width := 0
	for _, supply := range state.supplies {
		width = max(width, len([]rune(supply[0])))
	}

	for _, supply := range state.supplies {
		req.Printf("    %s%s  %s", supply[0], strings.Repeat(" ", width-len([]rune(supply[0]))), supply[1])
	}

	req.Printf("  errors:   %s", cmp.Or(strings.Join(state.errors, ", "), "none"))
	req.Printf("  alerts:   %s", cmp.Or(strings.Join(state.alerts, "; "), "none"))
}
