package supermicro

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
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
				"thresholds, the fans and their speed, the power supplies, their redundancy and the power the " +
				"server draws (Chassis Thermal and Power). Sensors that are absent are left out; any reading " +
				"whose health is not OK is listed again at the end.",
		},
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
	Name, FanName, ReadingUnits, MemberID string
	ReadingCelsius, Reading, ReadingRPM   *float64
	ReadingVolts                          *float64
	UpperThresholdCritical                *float64
	UpperThresholdNonCritical             *float64
	LowerThresholdCritical                *float64
	Status                                status
}

type thermal struct {
	Temperatures, Fans []reading
}

type supply struct {
	Name, Model, SerialNumber                                 string
	PowerInputWatts, LastPowerOutputWatts, PowerCapacityWatts *float64
	LineInputVoltage                                          *float64
	Status                                                    status
}

type redundancy struct {
	Name, Mode      string
	MinNumNeeded    *int
	MaxNumSupported *int
	Status          status
}

type powerControl struct {
	PowerMetrics struct {
		AverageConsumedWatts, MaxConsumedWatts, MinConsumedWatts *float64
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

	var alarms []string

	rows := [][]string{{"SENSOR", "READING", "THRESHOLDS", "HEALTH"}}
	rows, alarms = temperatureRows(rows, alarms, heat.Temperatures)
	rows, alarms = fanRows(rows, alarms, heat.Fans)
	rows, alarms = supplyRows(rows, alarms, power.PowerSupplies)
	rows, alarms = voltageRows(rows, alarms, power.Voltages)

	err = printTable(req, rows)
	if err != nil {
		return err
	}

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

	if len(alarms) == 0 {
		req.Printf("%s: every sensor reads OK", req.Name)

		return nil
	}

	req.Printf("%s: %d not OK: %s", req.Name, len(alarms), strings.Join(alarms, "; "))

	return nil
}

func temperatureRows(rows [][]string, alarms []string, readings []reading) ([][]string, []string) {
	for _, item := range readings {
		if item.Status.State == stateAbsent || item.ReadingCelsius == nil {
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
			item.Name, number(item.ReadingCelsius) + " °C", joinOrDash(limits), healthOf(item.Status),
		})
		alarms = alarm(alarms, item.Name, item.Status)
	}

	return rows, alarms
}

func fanRows(rows [][]string, alarms []string, readings []reading) ([][]string, []string) {
	for _, item := range readings {
		value := cmp.Or(item.Reading, item.ReadingRPM)
		if item.Status.State == stateAbsent || value == nil {
			continue
		}

		name := cmp.Or(item.Name, item.FanName)
		unit := cmp.Or(item.ReadingUnits, "RPM")

		limits := missing
		if item.LowerThresholdCritical != nil {
			limits = "critical below " + number(item.LowerThresholdCritical) + " " + unit
		}

		rows = append(rows, []string{name, number(value) + " " + unit, limits, healthOf(item.Status)})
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
		if item.Status.State == stateAbsent || item.ReadingVolts == nil {
			continue
		}

		rows = append(rows, []string{item.Name, number(item.ReadingVolts) + " V", missing, healthOf(item.Status)})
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

	current := &bootState{target: "", enabled: "", mode: "", etag: response.Header.Get("ETag"), allowed: nil}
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
		value, chosen := current.choose(target)
		if !chosen {
			return fmt.Errorf("%w: target must be show, one of %s or a target the BMC lists (%s), not %q",
				action.ErrArguments, strings.Join(slices.Sorted(maps.Keys(bootTargets())), ", "),
				joinOrDash(current.allowed), target)
		}

		err = client.setBoot(ctx, req, current, value)
		if err != nil {
			return err
		}

		current, err = client.bootState(ctx)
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
	enabled := bootOnce

	switch {
	case value == bootNone:
		enabled = bootDisabled
	case req.Args.Bool("persistent"):
		enabled = bootAlways
	}

	return r.send(ctx, http.MethodPatch, systemPath, map[string]any{
		bootField: map[string]string{bootTarget: value, bootEnabled: enabled},
	}, current.etag)
}

// missing stands for a value the BMC does not give.
const missing = "-"

// printTable writes rows, the header first, as aligned columns without trailing spaces.
func printTable(req *action.Request, rows [][]string) error {
	var text bytes.Buffer

	writer := tabwriter.NewWriter(&text, 0, 0, 2, ' ', 0) //nolint:mnd // Two spaces between columns.

	for _, row := range rows {
		_, err := fmt.Fprintln(writer, strings.Join(row, "\t"))
		if err != nil {
			return fmt.Errorf("format table: %w", err)
		}
	}

	err := writer.Flush()
	if err != nil {
		return fmt.Errorf("format table: %w", err)
	}

	for line := range strings.Lines(text.String()) {
		req.Printf("%s", strings.TrimRight(line, " \n"))
	}

	return nil
}
