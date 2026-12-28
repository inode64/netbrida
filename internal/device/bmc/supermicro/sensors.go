package supermicro

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/uniform"
)

const (
	thermalPath = chassisPath + "/Thermal"
	powerPath   = chassisPath + "/Power"
	healthOK    = "OK"
	stateAbsent = "Absent"
	// Boot override fields of ComputerSystem.
	bootField    = "Boot"
	bootTarget   = "BootSourceOverrideTarget"
	bootEnabled  = "BootSourceOverrideEnabled"
	bootAllowed  = bootTarget + "@Redfish.AllowableValues"
	bootOnce     = "Once"
	bootAlways   = "Continuous"
	bootDisabled = "Disabled"
	// bootNone is the Redfish target that cancels the override.
	bootNone    = "None"
	paramTarget = "target"
	targetShow  = "show"
)

// bootTargets maps the targets boot takes to their Redfish values, the standard one first: X11 firmware
// lists CD/DVD and UsbKey where X10 and the schema say Cd and Usb.
func bootTargets() map[string][]string {
	return map[string][]string{
		"none": {bootNone}, "pxe": {"Pxe"}, "hdd": {"Hdd"}, "cd": {"Cd", "CD/DVD"}, "usb": {"Usb", "UsbKey"},
		"bios": {"BiosSetup"},
	}
}

func sensorSpecs() []*action.Spec {
	targets := slices.Sorted(maps.Keys(bootTargets()))

	return []*action.Spec{
		{
			Run: sensors, Kind: config.KindBMC, Name: "sensors", Families: families(), Change: nil,
			Level: config.LevelRead, Params: nil,
			Summary: "Show the physical health of the server by Redfish, read only: the temperatures with their " +
				"thresholds, the fans and their speed, the power supplies, their redundancy, the power the " +
				"server draws (Chassis Thermal and Power) and the chassis intrusion sensor. Sensors that are " +
				"absent are left out; any reading whose health is not OK, and an intrusion, is listed again at " +
				"the end.",
		},
		intrusionSpec(),
		{
			Run: boot, Kind: config.KindBMC, Name: "boot", Families: families(), Level: config.LevelRead,
			Change: &action.Change{Level: config.LevelAdmin, Asked: func(args action.Args) bool {
				target := args.String(paramTarget)

				return target != "" && target != targetShow
			}},
			Summary: "Show where the server boots from next (the Redfish boot override and the targets the BMC " +
				"takes), or set it: the next boot only, or every boot with persistent. none cancels the " +
				"override. Nothing restarts: the server takes it at its next boot (see power).",
			Params: []action.Param{
				{
					Name: paramTarget, Type: action.String, Required: false,
					Description: "show (default), " + strings.Join(targets, ", ") + ", or a target the BMC lists.",
				},
				{
					Name: "persistent", Type: action.Boolean, Required: false,
					Description: "Boot from target every time (Continuous) rather than once.",
				},
			},
		},
	}
}

// status is the Status of a Redfish resource.
type status struct {
	State, Health string
}

// reading is a sensor of Thermal or Power; field names follow the Redfish schema, which encoding/json
// matches without tags. FanName and ReadingRPM are those of the Thermal 1.0 schema of older firmware.
type reading struct {
	Name, FanName, ReadingUnits         string
	ReadingCelsius, Reading, ReadingRPM *float64
	ReadingVolts                        *float64
	UpperThresholdCritical              *float64
	UpperThresholdNonCritical           *float64
	LowerThresholdCritical              *float64
	Status                              status
}

type thermal struct {
	Temperatures, Fans []reading
}

type supply struct {
	Name                                                      string
	PowerInputWatts, LastPowerOutputWatts, PowerCapacityWatts *float64
	LineInputVoltage                                          *float64
	Status                                                    status
}

type redundancy struct {
	Name, Mode   string
	MinNumNeeded *int
	Status       status
}

type powerControl struct {
	PowerMetrics struct {
		AverageConsumedWatts, MaxConsumedWatts *float64
	}
	PowerConsumedWatts *float64
	PowerCapacityWatts *float64
	Name               string
}

type powerReadings struct {
	PowerControl  []powerControl
	PowerSupplies []supply
	Redundancy    []redundancy
	Voltages      []reading
}

func sensors(ctx context.Context, req *action.Request) error {
	client, err := newRedfish(req)
	if err != nil {
		return err
	}

	var heat thermal

	err = client.get(ctx, thermalPath, &heat)
	if err != nil {
		return err
	}

	var power powerReadings

	err = client.get(ctx, powerPath, &power)
	if err != nil {
		return err
	}

	// The chassis Health stays OK while the intrusion sensor is asserted, so it is read on its own.
	sensor, _, err := client.readIntrusion(ctx)
	if err != nil {
		return err
	}

	var alarms []string

	rows := [][]string{{"SENSOR", "READING", "THRESHOLDS", "HEALTH"}}
	rows, alarms = temperatureRows(rows, alarms, heat.Temperatures)
	rows, alarms = fanRows(rows, alarms, heat.Fans)
	rows, alarms = supplyRows(rows, alarms, power.PowerSupplies)
	rows, alarms = voltageRows(rows, alarms, power.Voltages)

	err = uniform.PrintTable(req, rows)
	if err != nil {
		return err
	}

	alarms = printTrailer(req, &power, &sensor, alarms)

	// The first row is the heading.
	if len(alarms) == 0 && len(rows) == 1 {
		req.Printf("%s: the BMC gives no reading of any sensor", req.Name)

		return nil
	}

	if silent := withoutReading(&heat, power.Voltages); len(alarms) == 0 && silent > 0 {
		req.Printf("%s: every sensor with a reading reads OK; %d give none", req.Name, silent)

		return nil
	}

	if len(alarms) == 0 {
		req.Printf("%s: every sensor reads OK", req.Name)

		return nil
	}

	req.Printf("%s: %d not OK: %s", req.Name, len(alarms), strings.Join(alarms, "; "))

	return nil
}

// printTrailer writes what follows the table: the power drawn, the redundancy of the supplies and the
// intrusion sensor, adding their alarms to alarms.
func printTrailer(req *action.Request, power *powerReadings, sensor *physicalSecurity, alarms []string) []string {
	for _, control := range power.PowerControl {
		req.Printf("%s", consumption(&control))
	}

	for _, group := range power.Redundancy {
		line := fmt.Sprintf("redundancy %s: %s, %s", cmp.Or(group.Name, "-"), cmp.Or(group.Mode, "-"),
			healthOf(group.Status))
		if group.MinNumNeeded != nil {
			line += fmt.Sprintf(", %d needed", *group.MinNumNeeded)
		}

		req.Printf("%s", line)

		if group.Status.Health != "" && group.Status.Health != healthOK {
			alarms = append(alarms, "redundancy "+cmp.Or(group.Name, group.Mode)+": "+group.Status.Health)
		}
	}

	if sensor.IntrusionSensor != "" {
		req.Printf("%s", describeIntrusion(sensor))

		if sensor.IntrusionSensor != intrusionNormal {
			alarms = append(alarms, "chassis intrusion "+sensor.IntrusionSensor)
		}
	}

	return alarms
}

// unread tells whether to leave a sensor out: it is absent, or has no reading and nothing wrong.
func unread(value *float64, current status) bool {
	return current.State == stateAbsent || value == nil && (current.Health == "" || current.Health == healthOK)
}

// withoutReading counts the sensors unread leaves out though they are there, as all are while the server is off.
func withoutReading(heat *thermal, voltages []reading) int {
	count := 0
	tally := func(value *float64, current status) {
		if current.State != stateAbsent && unread(value, current) {
			count++
		}
	}

	for _, item := range heat.Temperatures {
		tally(item.ReadingCelsius, item.Status)
	}

	for _, item := range heat.Fans {
		tally(cmp.Or(item.Reading, item.ReadingRPM), item.Status)
	}

	for _, item := range voltages {
		tally(item.ReadingVolts, item.Status)
	}

	return count
}

func temperatureRows(rows [][]string, alarms []string, readings []reading) ([][]string, []string) {
	for _, item := range readings {
		if unread(item.ReadingCelsius, item.Status) {
			continue
		}

		var limits []string
		if item.UpperThresholdNonCritical != nil {
			limits = append(limits, "warn "+number(item.UpperThresholdNonCritical)+" °C")
		}

		if item.UpperThresholdCritical != nil {
			limits = append(limits, "critical "+number(item.UpperThresholdCritical)+" °C")
		}

		rows = append(rows, []string{
			item.Name, measure(item.ReadingCelsius, "°C"), joinOrDash(limits), healthOf(item.Status),
		})
		alarms = alarm(alarms, item.Name, item.Status)
	}

	return rows, alarms
}

func fanRows(rows [][]string, alarms []string, readings []reading) ([][]string, []string) {
	for _, item := range readings {
		value := cmp.Or(item.Reading, item.ReadingRPM)
		if unread(value, item.Status) {
			continue
		}

		name := cmp.Or(item.Name, item.FanName)
		unit := cmp.Or(item.ReadingUnits, "RPM")

		limits := missing
		if item.LowerThresholdCritical != nil {
			limits = "critical below " + number(item.LowerThresholdCritical) + " " + unit
		}

		rows = append(rows, []string{name, measure(value, unit), limits, healthOf(item.Status)})
		alarms = alarm(alarms, name, item.Status)
	}

	return rows, alarms
}

func supplyRows(rows [][]string, alarms []string, supplies []supply) ([][]string, []string) {
	for _, item := range supplies {
		if item.Status.State == stateAbsent {
			continue
		}

		var parts []string
		if item.PowerInputWatts != nil {
			parts = append(parts, "in "+number(item.PowerInputWatts)+" W")
		}

		if item.LastPowerOutputWatts != nil {
			parts = append(parts, "out "+number(item.LastPowerOutputWatts)+" W")
		}

		if item.LineInputVoltage != nil {
			parts = append(parts, number(item.LineInputVoltage)+" V")
		}

		capacity := missing
		if item.PowerCapacityWatts != nil {
			capacity = "capacity " + number(item.PowerCapacityWatts) + " W"
		}

		rows = append(rows, []string{item.Name, joinOrDash(parts), capacity, healthOf(item.Status)})
		alarms = alarm(alarms, item.Name, item.Status)
	}

	return rows, alarms
}

func voltageRows(rows [][]string, alarms []string, readings []reading) ([][]string, []string) {
	for _, item := range readings {
		if unread(item.ReadingVolts, item.Status) {
			continue
		}

		rows = append(rows, []string{item.Name, measure(item.ReadingVolts, "V"), missing, healthOf(item.Status)})
		alarms = alarm(alarms, item.Name, item.Status)
	}

	return rows, alarms
}

// consumption describes what the server draws.
func consumption(control *powerControl) string {
	line := "power " + cmp.Or(control.Name, "consumed") + ": "
	if control.PowerConsumedWatts == nil {
		return line + missing
	}

	line += number(control.PowerConsumedWatts) + " W"

	metrics := control.PowerMetrics
	if metrics.AverageConsumedWatts != nil && metrics.MaxConsumedWatts != nil {
		line += fmt.Sprintf(" (average %s W, peak %s W)", number(metrics.AverageConsumedWatts),
			number(metrics.MaxConsumedWatts))
	}

	if control.PowerCapacityWatts != nil && *control.PowerCapacityWatts > 0 {
		line += " of " + number(control.PowerCapacityWatts) + " W"
	}

	return line
}

func alarm(alarms []string, name string, current status) []string {
	if current.Health == "" || current.Health == healthOK {
		return alarms
	}

	return append(alarms, name+" "+current.Health)
}

func healthOf(current status) string {
	return cmp.Or(current.Health, missing)
}

func number(value *float64) string {
	return strconv.FormatFloat(*value, 'f', -1, 64)
}

func measure(value *float64, unit string) string {
	if value == nil {
		return missing
	}

	return number(value) + " " + unit
}

func joinOrDash(parts []string) string {
	return cmp.Or(strings.Join(parts, ", "), missing)
}

// bootState is the boot override of the server.
type bootState struct {
	target, enabled, mode, etag string
	allowed                     []string
}

func (r *redfish) bootState(ctx context.Context) (*bootState, error) {
	response, err := r.fetch(ctx, systemPath)
	if err != nil {
		return nil, err
	}

	var fields struct {
		Boot map[string]json.RawMessage
	}

	err = decode(response.Body, &fields)
	if err != nil {
		return nil, err
	}

	if fields.Boot == nil {
		return nil, fmt.Errorf("%w: no %s in %s", errUnsupported, bootField, systemPath)
	}

	current := &bootState{target: "", enabled: "", mode: "", etag: etagOf(response), allowed: nil}
	text := func(name string) string {
		var value string

		_ = json.Unmarshal(fields.Boot[name], &value) //nolint:errcheck // A missing field stays empty.

		return value
	}
	current.target, current.enabled, current.mode = text(bootTarget), text(bootEnabled), text("BootSourceOverrideMode")

	_ = json.Unmarshal(fields.Boot[bootAllowed], &current.allowed) //nolint:errcheck // Optional.

	return current, nil
}

func boot(ctx context.Context, req *action.Request) error {
	target := req.Args.String(paramTarget)

	client, err := newRedfish(req)
	if err != nil {
		return err
	}

	current, err := client.bootState(ctx)
	if err != nil {
		return err
	}

	if target != "" && target != targetShow {
		current, err = client.changeBoot(ctx, req, current, target)
		if err != nil {
			return err
		}
	}

	line := fmt.Sprintf("%s: boot override %s, %s", req.Name, cmp.Or(current.target, missing),
		cmp.Or(current.enabled, missing))
	if current.mode != "" {
		line += ", mode " + current.mode
	}

	if len(current.allowed) > 0 {
		line += " (targets: " + strings.Join(current.allowed, ", ") + ")"
	}

	req.Printf("%s", line)

	return nil
}

// changeBoot sets the override to target and returns the one the BMC has then.
func (r *redfish) changeBoot(
	ctx context.Context, req *action.Request, before *bootState, target string,
) (*bootState, error) {
	value, chosen := before.choose(target)
	if !chosen {
		return nil, fmt.Errorf("%w: target must be show, one of %s or a target the BMC lists (%s), not %q",
			action.ErrArguments, strings.Join(slices.Sorted(maps.Keys(bootTargets())), ", "),
			joinOrDash(before.allowed), target)
	}

	err := r.setBoot(ctx, req, before, value)
	if err != nil {
		return nil, err
	}

	current, err := r.bootState(ctx)
	if err != nil {
		return nil, err
	}

	// Off is no override, whatever target the BMC keeps for it: Redfish only takes back whether it is on.
	wrong := current.target != value && value != bootNone || current.enabled != bootMode(req, value)
	if current.kept(before) && wrong {
		return nil, fmt.Errorf("%w: the BMC took the change but kept the boot override %s, %s", errUnexpected,
			cmp.Or(current.target, missing), cmp.Or(current.enabled, missing))
	}

	return current, nil
}

// kept tells whether the override is the one before a change.
func (b *bootState) kept(before *bootState) bool {
	return b.target == before.target && b.enabled == before.enabled
}

// choose finds the Redfish value of target: the first of its names the BMC lists, else one the BMC lists
// under that name in any case. A BMC that lists none takes the standard name.
func (b *bootState) choose(target string) (string, bool) {
	names := bootTargets()[target]
	if len(b.allowed) == 0 && len(names) > 0 {
		return names[0], true
	}

	for _, name := range names {
		if slices.Contains(b.allowed, name) {
			return name, true
		}
	}

	index := slices.IndexFunc(b.allowed, func(value string) bool { return strings.EqualFold(value, target) })
	if index < 0 {
		return "", false
	}

	return b.allowed[index], true
}

func (r *redfish) setBoot(ctx context.Context, req *action.Request, current *bootState, value string) error {
	return r.send(ctx, http.MethodPatch, systemPath, map[string]any{
		bootField: map[string]string{bootTarget: value, bootEnabled: bootMode(req, value)},
	}, current.etag)
}

// bootMode is how long the override to value lasts, as the arguments ask.
func bootMode(req *action.Request, value string) string {
	switch {
	case value == bootNone:
		return bootDisabled
	case req.Args.Bool("persistent"):
		return bootAlways
	default:
		return bootOnce
	}
}

// missing stands for a value the BMC does not give.
const missing = "-"
