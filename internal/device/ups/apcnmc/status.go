package apcnmc

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/transport/snmpclient"
)

// PowerNet-MIB of APC, scalars under upsBasic and upsAdv (.1.3.6.1.4.1.318.1.1.1).
const (
	apcModel          = ".1.3.6.1.4.1.318.1.1.1.1.1.1.0"
	apcFirmware       = ".1.3.6.1.4.1.318.1.1.1.1.2.1.0"
	apcSerial         = ".1.3.6.1.4.1.318.1.1.1.1.2.3.0"
	apcBatteryStatus  = ".1.3.6.1.4.1.318.1.1.1.2.1.1.0"
	apcCapacity       = ".1.3.6.1.4.1.318.1.1.1.2.2.1.0"
	apcTemperature    = ".1.3.6.1.4.1.318.1.1.1.2.2.2.0"
	apcRuntime        = ".1.3.6.1.4.1.318.1.1.1.2.2.3.0"
	apcReplace        = ".1.3.6.1.4.1.318.1.1.1.2.2.4.0"
	apcInputVoltage   = ".1.3.6.1.4.1.318.1.1.1.3.2.1.0"
	apcOutputStatus   = ".1.3.6.1.4.1.318.1.1.1.4.1.1.0"
	apcOutputVoltage  = ".1.3.6.1.4.1.318.1.1.1.4.2.1.0"
	apcOutputLoad     = ".1.3.6.1.4.1.318.1.1.1.4.2.3.0"
	apcOutputWatts    = ".1.3.6.1.4.1.318.1.1.1.4.2.8.0"
	apcTestResult     = ".1.3.6.1.4.1.318.1.1.1.7.2.3.0"
	apcTestDate       = ".1.3.6.1.4.1.318.1.1.1.7.2.4.0"
	apcReplaceNeeded  = "2"
	apcOutputOnLine   = "2"
	apcBatteryNormal  = "2"
	ticksPerMinute    = 6000
	minutesPerHour    = 60
	statusTimeout     = 5 * time.Second
	commandSelfTest   = "ups -s start"
	alarmsNone        = "0"
	upsOutputNormal   = "3"
	upsBatteryNormal  = "2"
	upsTestInProgress = "5"
)

// UPS-MIB (RFC 1628), for what PowerNet-MIB leaves out; the input and output tables are read on line 1.
const (
	upsModel         = ".1.3.6.1.2.1.33.1.1.2.0"
	upsSoftware      = ".1.3.6.1.2.1.33.1.1.3.0"
	upsBatteryStatus = ".1.3.6.1.2.1.33.1.2.1.0"
	upsMinutes       = ".1.3.6.1.2.1.33.1.2.3.0"
	upsCharge        = ".1.3.6.1.2.1.33.1.2.4.0"
	upsTemperature   = ".1.3.6.1.2.1.33.1.2.7.0"
	upsInputVoltage  = ".1.3.6.1.2.1.33.1.3.3.1.3.1"
	upsOutputSource  = ".1.3.6.1.2.1.33.1.4.1.0"
	upsOutputVoltage = ".1.3.6.1.2.1.33.1.4.4.1.2.1"
	upsOutputWatts   = ".1.3.6.1.2.1.33.1.4.4.1.4.1"
	upsOutputLoad    = ".1.3.6.1.2.1.33.1.4.4.1.5.1"
	upsAlarms        = ".1.3.6.1.2.1.33.1.6.1.0"
	upsTestSummary   = ".1.3.6.1.2.1.33.1.7.3.0"
)

var errNoCommunity = errors.New("no SNMP community: set global.snmp.community or community_file")

// agent reads SNMP objects; tests replace the client.
type agent interface {
	Get(ctx context.Context, oids ...string) ([]snmpclient.Variable, error)
}

// monitor reads the state of the UPS by SNMP.
type monitor struct {
	connect func(host string, options *snmpclient.Options) agent
}

//nolint:ireturn // The agent interface lets tests replace the SNMP client.
func connectSNMP(host string, options *snmpclient.Options) agent {
	return snmpclient.New(host, options)
}

func statusSpecs() []*action.Spec {
	return []*action.Spec{
		{
			Run: (&monitor{connect: connectSNMP}).status, Kind: config.KindUPS, Name: "status",
			Families: families(), Change: nil, Level: config.LevelRead, Params: nil,
			Summary: "Show the state of the UPS by SNMP, read only: model, serial and firmware, the output " +
				"(on line or on battery, load in % and W, voltage), the input voltage, the battery (status, " +
				"charge, temperature and estimated runtime) and the result and date of the last self-test, " +
				"from PowerNet-MIB and UPS-MIB, with the alarms at the end.",
		},
		{
			Run: func(ctx context.Context, req *action.Request) error {
				return newCard(req).selfTest(ctx)
			},
			Kind: config.KindUPS, Name: "self-test", Families: families(), Change: nil,
			Level: config.LevelWrite, Params: nil,
			Summary: "Start a self-test of the UPS from the card console (ups -s start): the UPS runs on its " +
				"batteries for a few seconds and goes back on line. With weak batteries the load may drop, so " +
				"look at status first. status shows the result once the test ends, after about a minute." +
				consoleNote,
		},
	}
}

func (c *card) selfTest(ctx context.Context) error {
	transcript, err := c.run(ctx, commandSelfTest)
	if err != nil {
		return err
	}

	code, err := result(transcript, commandSelfTest)
	if err != nil {
		return err
	}

	c.req.Printf("%s: self-test started (%s); status shows its result in a minute", c.req.Name, code)

	return nil
}

func (m *monitor) status(ctx context.Context, req *action.Request) error {
	community, err := req.Community()
	if err != nil {
		return err
	}

	if community == "" {
		return errNoCommunity
	}

	client := m.connect(req.Address(), &snmpclient.Options{
		Community: community, Timeout: statusTimeout, Retries: 1, Port: 0,
	})
	values := map[string]snmpclient.Variable{}

	// Two requests: a card without UPS-MIB answers the first, and old cards refuse long ones.
	for _, oids := range [][]string{
		{
			apcModel, apcFirmware, apcSerial, apcBatteryStatus, apcCapacity, apcTemperature, apcRuntime, apcReplace,
			apcInputVoltage, apcOutputStatus, apcOutputVoltage, apcOutputLoad, apcOutputWatts, apcTestResult,
			apcTestDate,
		},
		{
			upsModel, upsSoftware, upsBatteryStatus, upsMinutes, upsCharge, upsTemperature, upsInputVoltage,
			upsOutputSource, upsOutputVoltage, upsOutputWatts, upsOutputLoad, upsAlarms, upsTestSummary,
		},
	} {
		variables, getErr := client.Get(ctx, oids...)
		if getErr != nil {
			return fmt.Errorf("by SNMP: %w", getErr)
		}

		for _, variable := range variables {
			values["."+variable.OID] = variable
		}
	}

	if len(values) == 0 {
		return fmt.Errorf("%w: the SNMP agent has neither PowerNet-MIB nor UPS-MIB", errUnexpected)
	}

	printStatus(req, upsReading(values))

	return nil
}

// upsState is what status shows, each field already written for the reader.
type upsState struct {
	model, serial, firmware                string
	output, load, watts, outVolts, inVolts string
	battery, charge, temperature, runtime  string
	test, testDate                         string
	alarms                                 []string
}

// upsReading reads the answers, PowerNet-MIB first.
func upsReading(values map[string]snmpclient.Variable) *upsState {
	text := func(oids ...string) string {
		for _, oid := range oids {
			if value := strings.TrimSpace(values[oid].Display()); value != "" {
				return value
			}
		}

		return ""
	}
	state := &upsState{
		model: text(apcModel, upsModel), serial: text(apcSerial), firmware: text(apcFirmware, upsSoftware),
		output: outputState(text(apcOutputStatus), text(upsOutputSource)), load: text(apcOutputLoad, upsOutputLoad),
		watts: text(apcOutputWatts, upsOutputWatts), outVolts: text(apcOutputVoltage, upsOutputVoltage),
		inVolts: text(apcInputVoltage, upsInputVoltage),
		battery: batteryState(text(apcBatteryStatus), text(upsBatteryStatus)),
		charge:  text(apcCapacity, upsCharge), temperature: text(apcTemperature, upsTemperature),
		runtime: runtimeText(text(apcRuntime), text(upsMinutes)),
		test:    testState(text(apcTestResult), text(upsTestSummary)), testDate: text(apcTestDate),
		alarms: nil,
	}

	return withAlarms(state, text)
}

// withAlarms lists what needs attention: the output off line, the battery, and the UPS-MIB alarm table.
func withAlarms(state *upsState, text func(oids ...string) string) *upsState {
	switch output, source := text(apcOutputStatus), text(upsOutputSource); {
	case output != "" && output != apcOutputOnLine:
		state.alarms = append(state.alarms, "output "+state.output)
	case output == "" && source != "" && source != upsOutputNormal:
		state.alarms = append(state.alarms, "output "+state.output)
	}

	switch battery, generic := text(apcBatteryStatus), text(upsBatteryStatus); {
	case battery != "" && battery != apcBatteryNormal:
		state.alarms = append(state.alarms, "battery "+state.battery)
	case battery == "" && generic != "" && generic != upsBatteryNormal:
		state.alarms = append(state.alarms, "battery "+state.battery)
	}

	if text(apcReplace) == apcReplaceNeeded {
		state.alarms = append(state.alarms, "battery needs replacing")
	}

	if count := text(upsAlarms); count != "" && count != alarmsNone {
		state.alarms = append(state.alarms, count+" UPS-MIB alarms (see net fleet)")
	}

	return state
}

func outputState(apc, generic string) string {
	if apc != "" {
		return cmp.Or(map[string]string{
			"1": "unknown", "2": "on line", "3": "on battery", "4": "on smart boost", "5": "timed sleeping",
			"6": "software bypass", "7": "off", "8": "rebooting", "9": "switched bypass",
			"10": "hardware failure bypass", "11": "sleeping until power returns", "12": "on smart trim",
			"13": "eco mode", "14": "hot standby", "15": "on battery test",
		}[apc], "state "+apc)
	}

	if generic != "" {
		return cmp.Or(map[string]string{
			"1": "other", "2": "none", "3": "on line", "4": "bypass", "5": "on battery", "6": "booster",
			"7": "reducer",
		}[generic], "source "+generic)
	}

	return missing
}

func batteryState(apc, generic string) string {
	names := map[string]string{"1": "unknown", "2": "normal", "3": "low"}

	switch {
	case apc != "":
		return cmp.Or(map[string]string{"4": "in fault condition"}[apc], names[apc], "state "+apc)
	case generic != "":
		return cmp.Or(map[string]string{"4": "depleted"}[generic], names[generic], "state "+generic)
	default:
		return missing
	}
}

func testState(apc, generic string) string {
	if apc != "" {
		return cmp.Or(map[string]string{
			"1": "passed", "2": "failed", "3": "invalid test", "4": "in progress",
		}[apc], "result "+apc)
	}

	if generic != "" {
		return cmp.Or(map[string]string{
			"1": "passed", "2": "passed with a warning", "3": "failed", "4": "aborted", upsTestInProgress: "in progress",
			"6": "never run",
		}[generic], "result "+generic)
	}

	return missing
}

// runtimeText writes the estimated runtime from the TimeTicks of PowerNet-MIB or the minutes of UPS-MIB.
func runtimeText(ticks, minutes string) string {
	count, err := strconv.Atoi(minutes)

	value, ticksErr := strconv.ParseInt(ticks, 10, 64)
	if ticksErr == nil {
		count, err = int(value/ticksPerMinute), nil
	}

	if err != nil {
		return missing
	}

	if count < minutesPerHour {
		return strconv.Itoa(count) + " min"
	}

	return fmt.Sprintf("%d h %d min", count/minutesPerHour, count%minutesPerHour)
}

func printStatus(req *action.Request, state *upsState) {
	heading := cmp.Or(state.model, "UPS")
	if state.serial != "" {
		heading += ", serial " + state.serial
	}

	if state.firmware != "" {
		heading += ", firmware " + state.firmware
	}

	output := state.output
	if state.load != "" {
		output += ", load " + state.load + "%"
	}

	if state.watts != "" {
		output += " (" + state.watts + " W)"
	}

	if state.outVolts != "" {
		output += ", " + state.outVolts + " V"
	}

	battery := state.battery
	if state.charge != "" {
		battery += ", charge " + state.charge + "%"
	}

	if state.temperature != "" {
		battery += ", " + state.temperature + " °C"
	}

	test := state.test
	if state.testDate != "" {
		test += " on " + state.testDate
	}

	req.Printf("%s: %s", req.Name, heading)
	req.Printf("  output:    %s", output)
	req.Printf("  input:     %s", cmp.Or(volts(state.inVolts), missing))
	req.Printf("  battery:   %s, runtime %s", battery, state.runtime)
	req.Printf("  self-test: %s", test)
	req.Printf("  alarms:    %s", cmp.Or(strings.Join(state.alarms, "; "), "none"))
}

func volts(value string) string {
	if value == "" {
		return ""
	}

	return value + " V"
}

// missing stands for a value the UPS does not give.
const missing = "-"
