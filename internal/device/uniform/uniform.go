// Package uniform defines the functions several device types offer under one name, with one parameter list
// and one output format, so MCP clients and scripts read every device the same way.
package uniform

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"text/tabwriter"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/backups"
	"github.com/inode64/netbrida/internal/config"
)

// Names of the shared functions.
const (
	Interfaces = "interfaces"
	Uptime     = "uptime"
	SNMP       = "snmp"
	Backup     = "backup"
	Restore    = "restore"
	Reboot     = "reboot"
)

// Parameters of the shared functions.
const (
	ParamState = "state"
	ParamFile  = "file"
	ParamVia   = "via"
	// ParamCommands, ParamPause and ParamTimeout are the parameters of the console function.
	ParamCommands = "commands"
	ParamPause    = "pause"
	ParamTimeout  = "timeout"
)

// Channels check logs in through.
const (
	ViaWeb     = "web"
	ViaConsole = "console"
)

// Check is the name of the login check.
const Check = "check"

// CheckSpec logs in afresh through the web or the console with the configured credentials. Every
// device type shares its name and parameter, so a check of many devices asks each one the same way.
func CheckSpec(kind config.Kind, families []string, note string, run Run) *action.Spec {
	return spec(kind, Check, "Log in afresh with the configured credentials, read only, through the web "+
		"or the console; a channel the family cannot check this way fails as unsupported."+note,
		config.LevelRead, []action.Param{{
			Name: ParamVia, Type: action.String, Required: false,
			Description: "web or console (default the channel the family manages the device by).",
		}}, families, run)
}

// CheckVia returns the channel a check asks for, fallback when none, refusing other values.
func CheckVia(req *action.Request, fallback string) (string, error) {
	switch via := req.Args.String(ParamVia); via {
	case "":
		return fallback, nil
	case ViaWeb, ViaConsole:
		return via, nil
	default:
		return "", fmt.Errorf("%w: via must be web or console, not %q", action.ErrArguments, via)
	}
}

// CheckLogin is the check of a family netbrida logs in to by via alone: login does it, and the other channel is
// refused.
func CheckLogin(ctx context.Context, req *action.Request, via string, login func(ctx context.Context) error) error {
	asked, err := CheckVia(req, via)
	if err != nil {
		return err
	}

	if asked != via {
		return NoCheck(req, asked)
	}

	err = login(ctx)
	if err != nil {
		return err
	}

	req.Printf("%s (%s): %s login as %s accepted", req.Name, req.Family, via, req.User())

	return nil
}

// NoCheck reports a channel the family of req has no login check for.
func NoCheck(req *action.Request, via string) error {
	return fmt.Errorf("%w: no %s login check for %s (%s)", action.ErrUnsupported, via, req.Name, req.Family)
}

// States of the snmp function.
const (
	StateShow    = "show"
	StateEnable  = "enable"
	StateDisable = "disable"
)

// Status of a port.
const (
	StatusUp       = "up"
	StatusDown     = "down"
	StatusDisabled = "disabled"
)

// Run is the body of a function.
type Run func(ctx context.Context, req *action.Request) error

// Port is one network interface as the interfaces function lists it. Name is how the device calls it and
// how the ports function of switches takes it back.
type Port struct {
	Name, Status, Speed, Description, Connection string
}

// System is what the uptime function shows; empty fields are left out.
type System struct {
	Name, Model, Serial, Firmware, Uptime string
}

// InterfacesSpec lists the interfaces.
func InterfacesSpec(kind config.Kind, families []string, note string, run Run) *action.Spec {
	return spec(kind, Interfaces, "List the network interfaces with their state (up, down or disabled), "+
		"speed and description, read only."+note, config.LevelRead, nil, families, run)
}

// UptimeSpec shows how long the device has been running.
func UptimeSpec(kind config.Kind, families []string, note string, run Run) *action.Spec {
	return spec(kind, Uptime, "Show how long the device has been running, with its name, model, serial number "+
		"and firmware version where it reports them, read only."+note, config.LevelRead, nil, families, run)
}

// SNMPSpec shows, enables or disables the SNMP agent.
func SNMPSpec(kind config.Kind, families []string, note string, run Run) *action.Spec {
	return spec(kind, SNMP, "Show, enable or disable the SNMP agent of the device. Enabling keeps the "+
		"communities and users the device already has; disabling stops monitoring such as LibreNMS. A change "+
		"is saved so it survives a reboot, and the function shows the resulting state, or on airOS radios what it "+
		"changed in the configuration."+note,
		config.LevelAdmin, []action.Param{{
			Name: ParamState, Type: action.String, Required: false,
			Description: "show (default), enable or disable.",
		}}, families, run)
}

// BackupSpec downloads the configuration.
func BackupSpec(kind config.Kind, families []string, note string, run Run) *action.Spec {
	return spec(kind, Backup, "Download the configuration the device starts with, as the backup of its web "+
		"or console does, into the backups directory with owner-only permissions; restore takes the file "+
		"back."+note, config.LevelBackup, nil, families, run)
}

// RestoreSpec loads a configuration saved by backup.
func RestoreSpec(kind config.Kind, families []string, note string, run Run) *action.Spec {
	return spec(kind, Restore, "Load into the device a configuration file of the backups directory, as "+
		"backup saved it, the way the restore of its web or console does. Some devices apply it at once and "+
		"others on their next start or by rebooting themselves; the output says which. Take a backup first."+
		note, config.LevelAdmin, []action.Param{{
		Name: ParamFile, Type: action.String, Required: true,
		Description: "File in the backups directory, by name or by its absolute path there.",
	}}, families, run)
}

// RebootSpec reboots the device.
func RebootSpec(kind config.Kind, families []string, note string, run Run) *action.Spec {
	return spec(kind, Reboot, "Reboot the device without saving its running configuration and wait until "+
		"it answers again."+note, config.LevelAdmin, nil, families, run)
}

// State returns the state argument of the snmp function.
func State(req *action.Request) (string, error) {
	switch state := req.Args.String(ParamState); state {
	case "", StateShow:
		return StateShow, nil
	case StateEnable, StateDisable:
		return state, nil
	default:
		return "", fmt.Errorf("%w: state must be show, enable or disable, not %q", action.ErrArguments, state)
	}
}

// ReadRestore returns the content of the file argument of the restore function, which must be in the
// backups directory.
func ReadRestore(req *action.Request) ([]byte, error) {
	files, err := backups.Open(req)
	if err != nil {
		return nil, err
	}

	defer files.Close() //nolint:errcheck // Read-only.

	data, err := files.Read(req.Args.String(ParamFile))
	if err != nil {
		return nil, err
	}

	if len(data) == 0 {
		return nil, fmt.Errorf("%w: %s is empty", action.ErrArguments, req.Args.String(ParamFile))
	}

	return data, nil
}

// ErrEmptyBackup reports a device that sent an empty configuration, which restore would refuse.
var ErrEmptyBackup = errors.New("the device sent an empty configuration")

// SaveBackup stores data in a new owner-only file of the backups directory named after the device and the
// time, ending in suffix, and returns its path. Empty data is no configuration and is not stored.
func SaveBackup(req *action.Request, suffix string, data []byte) (string, error) {
	if len(data) == 0 {
		return "", fmt.Errorf("backup of %s: %w", req.Name, ErrEmptyBackup)
	}

	files, err := backups.Open(req)
	if err != nil {
		return "", err
	}

	path, err := files.Create(req.Name+"-"+time.Now().Format(backups.StampLayout)+suffix, data)

	closeErr := files.Close()
	if err == nil {
		err = closeErr
	}

	if err != nil {
		return "", fmt.Errorf("backup of %s: %w", req.Name, err)
	}

	return path, nil
}

// PrintPorts writes ports as an aligned table.
func PrintPorts(req *action.Request, ports []Port) error {
	rows := make([][]string, 0, 1+len(ports))
	rows = append(rows, []string{"PORT", "STATUS", "SPEED", "DESCRIPTION"})

	for _, port := range ports {
		rows = append(rows, []string{port.Name, port.Status, port.Speed, port.Description})
	}

	return PrintTable(req, rows)
}

var (
	// tableCells splits a line of a table PrintTable wrote.
	tableCells = regexp.MustCompile(` {2,}`)
	// portsHeading is the heading of the table of an interfaces function.
	portsHeading = regexp.MustCompile(`(?m)^PORT {2,}STATUS\b`)
)

// ReadPorts reads back the name and the status of each port out of what an interfaces function wrote: the
// table PrintPorts writes, or the one of a switch, which adds columns. It ends at the first line that is no
// row, as the notes after the table.
func ReadPorts(output string) []Port {
	var ports []Port

	heading := portsHeading.FindStringIndex(output)
	if heading == nil {
		return nil
	}

	for _, line := range strings.Split(output[heading[1]:], "\n")[1:] {
		cells := tableCells.Split(line, -1)
		// A row holds at least the name and the status.
		if len(cells) < 2 || cells[0] == "" {
			break
		}

		ports = append(ports, Port{Name: cells[0], Status: cells[1], Speed: "", Description: "", Connection: ""})
	}

	return ports
}

// PrintCut writes at most the first width characters of a line a device answered. It hides the secrets first: the
// part of one a cut leaves no longer reads as that secret.
func PrintCut(req *action.Request, line string, width int) {
	runes := []rune(req.Masker.Mask(line))
	req.Printf("%s", string(runes[:min(len(runes), width)]))
}

// PrintJSON writes value as one indented JSON object, in one masked write.
func PrintJSON(req *action.Request, value any) error {
	data, err := json.MarshalIndent(value, "", "  ")
	if err != nil {
		return fmt.Errorf("encode JSON: %w", err)
	}

	_, err = req.Write(append(data, '\n'))

	return err
}

// LocalTime writes a time as people read it here.
func LocalTime(at time.Time) string {
	//nolint:gosmopolitan // Operators read the times of the audits and the monitor in the zone of this host.
	return at.In(time.Local).Format(time.DateTime)
}

// trailingSpaces is the padding tabwriter leaves after a cell when the last column of its row is empty.
var trailingSpaces = regexp.MustCompile(`(?m) +$`)

// PrintTable writes rows, the header first, as aligned columns without trailing spaces, in one masked write.
func PrintTable(req *action.Request, rows [][]string) error {
	var text bytes.Buffer

	table := tabwriter.NewWriter(&text, 0, 0, 2, ' ', 0) //nolint:mnd // Two spaces between columns.

	for _, row := range rows {
		_, err := fmt.Fprintln(table, strings.Join(row, "\t"))
		if err != nil {
			return fmt.Errorf("format table: %w", err)
		}
	}

	err := table.Flush()
	if err != nil {
		return fmt.Errorf("format table: %w", err)
	}

	_, err = req.Write(trailingSpaces.ReplaceAll(text.Bytes(), nil))

	return err
}

const (
	secondsPerDay  = 24 * 60 * 60
	secondsPerHour = 60 * 60
	secondsPerMin  = 60
)

// Duration writes an uptime in seconds as days and a clock, such as "3 days, 04:05:06".
func Duration(seconds int64) string {
	days := seconds / secondsPerDay
	clock := fmt.Sprintf("%02d:%02d:%02d", seconds%secondsPerDay/secondsPerHour,
		seconds%secondsPerHour/secondsPerMin, seconds%secondsPerMin)

	switch days {
	case 0:
		return clock
	case 1:
		return "1 day, " + clock
	default:
		return fmt.Sprintf("%d days, %s", days, clock)
	}
}

// PrintSystem writes the fields of system that the device reported.
func PrintSystem(req *action.Request, system System) {
	for _, field := range [...]struct{ label, value string }{
		{"name", system.Name},
		{"model", system.Model},
		{"serial", system.Serial},
		{"firmware", system.Firmware},
		{"uptime", system.Uptime},
	} {
		if field.value != "" {
			req.Printf("%s: %s", field.label, field.value)
		}
	}
}

func spec(kind config.Kind, name, summary string, level config.Level, params []action.Param, families []string,
	run Run,
) *action.Spec {
	return &action.Spec{
		Run:      run,
		Kind:     kind,
		Name:     name,
		Summary:  summary,
		Families: families,
		Params:   params,
		Change:   nil,
		Level:    level,
	}
}
