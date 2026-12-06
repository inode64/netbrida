package snmpports

import (
	"context"
	"maps"
	"math"
	"regexp"
	"slices"
	"strconv"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/transport/snmpclient"
)

// Transceiver diagnostics tables, all indexed by ifIndex.
const (
	// TPLINK-DDMSTATUS-MIB ddmStatusTable: text in °C, V, mA and mW; column 1 names the port.
	tplinkDDM     = ".1.3.6.1.4.1.11863.6.96.1.7.1.1"
	tplinkDDMPort = tplinkDDM + ".1"
	// DLINKSW-DDM-MIB dDdmIfInfoTable: millidegrees, centivolts, mA and tenths of a microwatt.
	dlinkDDM = ".1.3.6.1.4.1.171.14.72.1.4.1.1"
	// NMS-IF-MIB ifSfpParameterTable of FS (BDCOM) switches: 1/256 °C, 0.1 mV, 2 µA and hundredths of dBm.
	bdcomDDM = ".1.3.6.1.4.1.52642.9.63.1.7.1"
	// FS-MIB portOpticalMonitoringInfoTable: text in °C, V, mA and dBm, followed by the alarm state where
	// the switch has one.
	fsDDM = ".1.3.6.1.4.1.52642.2.1.45.1.2.11.1"
	// bdcomAbsent is what the FS (BDCOM) table holds for a value the module does not report.
	bdcomAbsent = "-65535"
	// voltDecimals shows the supply voltage to the hundredth, as the modules report it.
	voltDecimals = 2
)

var leadingNumber = regexp.MustCompile(`^\s*([+-]?\d+(?:\.\d+)?)`)

// optic is the diagnostics of one module, as numbers in °C, V, mA and dBm; NaN marks a value not reported.
type optic [5]float64

// source is one diagnostics table and how to turn its raw values into °C, V, mA and dBm.
type source struct {
	convert func(column int, value string) float64
	// columns are the OIDs of temperature, voltage, bias current, transmitted and received power.
	columns []string
}

func sources() []source {
	return []source{
		{convert: tplinkValue, columns: columns(tplinkDDM, "2", "3", "4", "5", "6")},
		{convert: dlinkValue, columns: columns(dlinkDDM, "1", "7", "13", "19", "25")},
		{convert: bdcomValue, columns: columns(bdcomDDM, "4", "5", "6", "2", "3")},
		{convert: fsValue, columns: columns(fsDDM, "2", "3", "4", "5", "6")},
	}
}

func columns(table string, numbers ...string) []string {
	oids := make([]string, 0, len(numbers))
	for _, number := range numbers {
		oids = append(oids, table+"."+number)
	}

	return oids
}

func (f *functions) optics(ctx context.Context, req *action.Request) error {
	client, err := f.open(req)
	if err != nil {
		return err
	}

	optics, err := readOptics(ctx, client)
	if err != nil {
		return err
	}

	if len(optics) == 0 {
		req.Printf("%s: no transceiver diagnostics by SNMP (TP-Link, D-Link or FS tables)", req.Name)

		return nil
	}

	names, err := walk(ctx, client, tplinkDDMPort)
	if err != nil {
		return err
	}

	// Names only help: a switch whose IF-MIB fails still shows its modules.
	list, portsErr := ports(ctx, client)
	if portsErr != nil {
		req.Printf("%s: no port names: %v", req.Name, portsErr)
	}

	indexes := slices.Sorted(maps.Keys(optics))

	rows := make([][]string, 0, len(indexes))

	for _, index := range indexes {
		name := named(list, 0, index)
		if label := names[0][strconv.Itoa(index)].Display(); label != "" {
			name = label
		}

		if name == "" {
			name = strconv.Itoa(index)
		}

		rows = append(rows, append([]string{name}, optics[index].values()...))
	}

	return uniform.PrintTable(
		req,
		append([][]string{{headPort, "TEMPERATURE", "VOLTAGE", "BIAS", "TX", "RX"}}, rows...),
	)
}

func readOptics(ctx context.Context, client snmpclient.Agent) (map[int]optic, error) {
	optics := map[int]optic{}
	for _, source := range sources() {
		err := read(ctx, client, source, optics)
		if err != nil {
			return nil, err
		}
	}

	return optics, nil
}

func (o optic) values() []string {
	return []string{
		format(o[0], 1, " C"), format(o[1], voltDecimals, " V"), format(o[2], 1, " mA"),
		format(o[3], 1, " dBm"), format(o[4], 1, " dBm"),
	}
}

// read adds the modules of one table; a module already found in another table keeps those values.
func read(ctx context.Context, client snmpclient.Agent, from source, optics map[int]optic) error {
	columns, err := walk(ctx, client, from.columns...)
	if err != nil {
		return err
	}

	found := map[int]optic{}

	for position, column := range columns {
		for index, variable := range column {
			number, convertErr := strconv.Atoi(index)
			if _, known := optics[number]; convertErr != nil || known {
				continue
			}

			item, seen := found[number]
			if !seen {
				item = optic{math.NaN(), math.NaN(), math.NaN(), math.NaN(), math.NaN()}
			}

			item[position] = from.convert(position, variable.Display())
			found[number] = item
		}
	}

	for number, item := range found {
		if slices.ContainsFunc(item[:], func(value float64) bool { return !math.IsNaN(value) }) {
			optics[number] = item
		}
	}

	return nil
}

// leading reads the number a text value starts with, NaN when it holds none, as "--" for no module.
func leading(value string) float64 {
	match := leadingNumber.FindStringSubmatch(value)
	if match == nil {
		return math.NaN()
	}

	number, err := strconv.ParseFloat(match[1], 64)
	if err != nil {
		return math.NaN()
	}

	return number
}

const (
	txColumn = 3
	rxColumn = 4
)

// tplinkValue reads the text of the TP-Link table; the powers are in milliwatts.
func tplinkValue(column int, value string) float64 {
	number := leading(value)
	if column >= txColumn {
		return decibels(number)
	}

	return number
}

// dlinkValue scales the integers of DLINKSW-DDM-MIB.
func dlinkValue(column int, value string) float64 {
	number := leading(value)

	switch column {
	case 0:
		return number / 1000 //nolint:mnd // Millidegrees.
	case 1:
		return number / 100 //nolint:mnd // Centivolts.
	case txColumn, rxColumn:
		return decibels(number / 10000) //nolint:mnd // Tenths of a microwatt to milliwatts.
	default:
		return number
	}
}

// bdcomValue scales the integers of NMS-IF-MIB.
func bdcomValue(column int, value string) float64 {
	if value == bdcomAbsent {
		return math.NaN()
	}

	number := leading(value)

	switch column {
	case 0:
		return number / 256 //nolint:mnd // 1/256 of a degree.
	case 1:
		return number / 10000 //nolint:mnd // Tenths of a millivolt.
	case 2: //nolint:mnd // The bias current column.
		return number * 2 / 1000 //nolint:mnd // Units of 2 µA.
	default:
		return number / 100 //nolint:mnd // Hundredths of dBm.
	}
}

// fsValue reads the text of FS-MIB, already in °C, V, mA and dBm.
func fsValue(_ int, value string) float64 { return leading(value) }

// decibels converts milliwatts to dBm; no light at all has no dBm and shows as -inf.
func decibels(milliwatts float64) float64 {
	if math.IsNaN(milliwatts) || milliwatts < 0 {
		return math.NaN()
	}

	return 10 * math.Log10(milliwatts) //nolint:mnd // Decibels.
}

func format(value float64, decimals int, unit string) string {
	switch {
	case math.IsNaN(value):
		return missing
	case math.IsInf(value, -1):
		return "no light"
	default:
		return strconv.FormatFloat(value, 'f', decimals, 64) + unit
	}
}
