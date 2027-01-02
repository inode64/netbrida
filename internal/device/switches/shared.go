package switches

import (
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/reach"
	"github.com/inode64/netbrida/internal/device/switches/snmpports"
	"github.com/inode64/netbrida/internal/device/uniform"
)

// The parameters of the shared functions, which each family reads.
const (
	ParamName         = "name"
	ParamSkipSyslog   = "skip_syslog"
	ParamSyslogLevel  = "syslog_level"
	ParamDescriptions = "descriptions"
	ParamImage        = "image"
	ParamVersion      = "version"
)

// Every family waits the same for a reboot: up to RebootDown for the switch to leave the network and up to
// RebootUp for it to answer again, which a firmware install or a stack makes long.
const (
	RebootDown = 3 * time.Minute
	RebootUp   = 10 * time.Minute
)

// WaitBack waits for the switch of req to leave the network after a reboot and answer again on port.
func WaitBack(ctx context.Context, req *action.Request, port string) error {
	return reach.Bounce(ctx, req, port, RebootDown, RebootUp)
}

// RebootNow reboots the switch of req with order, which saves nothing, and waits until it answers again on port. The
// session is not closed: it ends with the reboot.
func RebootNow[S Session](ctx context.Context, req *action.Request, family *Family, port string,
	order func(S) (string, error),
) error {
	err := Ending(ctx, req, family, func(session S) error {
		answer, err := order(session)
		if errors.Is(err, ErrUnexpected) {
			return err
		}

		if err != nil {
			// The switch may close the connection as it goes down; waiting tells.
			answer = err.Error()
		}

		req.Printf("%s: reboot without saving (%s): %s", req.Name, time.Now().Format(time.TimeOnly), answer)

		return nil
	})
	if err != nil {
		return err
	}

	return WaitBack(ctx, req, port)
}

// The functions below are implemented by several families. Each family builds its spec with these
// constructors so the MCP server can publish one tool per function with one parameter list.

// Run is the body of a function.
type Run = uniform.Run

func shared(name, summary string, level config.Level, params []action.Param, family string, run Run) *action.Spec {
	return &action.Spec{
		Run: run, Kind: config.KindSwitch, Name: name, Summary: summary, Families: []string{family},
		Params: params, Change: nil, Level: level,
	}
}

// BackupSpec downloads the configuration.
func BackupSpec(family string, run Run) *action.Spec {
	return uniform.BackupSpec(config.KindSwitch, []string{family}, " D-Link DGS-1210 switches keep two "+
		"configurations and both are downloaded.", run)
}

// RestoreSpec loads a configuration saved by backup.
func RestoreSpec(family string, run Run) *action.Spec {
	return uniform.RestoreSpec(config.KindSwitch, []string{family}, " D-Link DGS-1210 (into the configuration "+
		"it boots from) and TP-Link new switches reboot to apply it; D-Link DGS-1510, DGS-2000 and FS S3900 "+
		"switches apply it on their next start, so reboot them next without saving; TP-Link legacy switches "+
		"apply it at once or reboot.", run)
}

// InterfacesSpec lists the ports.
func InterfacesSpec(family string, run Run) *action.Spec {
	return uniform.InterfacesSpec(
		config.KindSwitch,
		[]string{family},
		" Switches also show connection type and SNMP CRC, input/output errors and discards. "+
			"Unavailable readings are marked -. Counters are cumulative since reset, not current error rates. "+
			"Port names are the ones ports and port-state take.",
		run,
	)
}

// UptimeSpec shows how long the switch has been running.
func UptimeSpec(family string, run Run) *action.Spec {
	return uniform.UptimeSpec(config.KindSwitch, []string{family}, "", run)
}

// SNMPSpec shows, enables or disables the SNMP agent.
func SNMPSpec(family string, run Run) *action.Spec {
	return uniform.SNMPSpec(config.KindSwitch, []string{family}, " FS S3900 switches have no switch for the "+
		"agent and only show its state.", run)
}

// VerifySNMP checks the agent state read back from the switch after a change.
func VerifySNMP(state, current string) error {
	if state != uniform.StateShow && current != EnabledText(state == uniform.StateEnable) {
		return fmt.Errorf("%w: SNMP is %s after %s", ErrUnexpected, current, state)
	}

	return nil
}

// ConfigureSpec sets the name and sends syslog to this host.
func ConfigureSpec(family string, run Run) *action.Spec {
	return shared("configure", "Set the system name, when given, and send syslog to the address the switch "+
		"reaches this host by (UDP 514), then save the startup configuration.", config.LevelWrite, []action.Param{
		{Name: ParamName, Description: "System name.", Type: action.String, Required: false},
		{Name: ParamSkipSyslog, Description: "Leave syslog untouched.", Type: action.Boolean, Required: false},
		{
			Name: ParamSyslogLevel, Type: action.Integer, Required: false,
			Description: "Highest syslog severity to send, 0-7 (default 6, or 7 on TP-Link; " +
				"use 5 when the switch floods with learned MAC messages).",
		},
	}, family, run)
}

// SyslogSettings reads the level and server for configure. An omitted level uses the family's default;
// skip_syslog leaves the server empty without looking up a route to the switch.
func SyslogSettings(ctx context.Context, req *action.Request, defaultLevel int) (string, int, error) {
	level := defaultLevel
	if req.Args.Has(ParamSyslogLevel) {
		level = req.Args.Int(ParamSyslogLevel)
	}

	if level < 0 || level > 7 {
		return "", 0, fmt.Errorf("%w: syslog_level must be 0-7", action.ErrArguments)
	}

	if req.Args.Bool(ParamSkipSyslog) {
		return "", level, nil
	}

	server, err := req.Server(ctx)

	return server, level, err
}

// TimeSpec takes the time from this host.
func TimeSpec(family string, run Run) *action.Spec {
	return shared("time", "Take the time by SNTP from the address the switch reaches this host by, in "+
		uniform.CentralEuropean+", "+
		"optionally set the system name where the family supports it, and save the startup configuration.",
		config.LevelWrite,
		[]action.Param{{Name: "name", Description: "System name to set too.", Type: action.String, Required: false}},
		family, run)
}

// CommunitySpec adds the read-only SNMP community of the configuration.
func CommunitySpec(family string, run Run) *action.Spec {
	return shared("community", "Add the read-only SNMP community of the configuration (snmp of the switch, or "+
		"else global.snmp) when the switch lacks it, keeping the communities it has, and save the startup "+
		"configuration. A community of that name with other access is left as it is. The community is hidden in "+
		"the output.", config.LevelAdmin, nil,
		family, run)
}

// ReadOnly is the access the community function gives, as the consoles name it.
const ReadOnly = "read-only"

// communityWord is what a community may hold here: consoles split commands at spaces, and webs refuse most
// symbols.
var communityWord = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)

// Community is the community of the configuration for the community function, refused before connecting
// when it is longer than limit or is not a plain word.
func Community(req *action.Request, limit int) (string, error) {
	community, err := req.SNMPCommunity()
	if err != nil {
		return "", err
	}

	if len(community) > limit || !communityWord.MatchString(community) {
		return "", fmt.Errorf("%w: this switch takes a community of up to %d letters, digits, dots, dashes or "+
			"underscores", action.ErrArguments, limit)
	}

	return community, nil
}

// SecuritySpec hardens the switch.
func SecuritySpec(family string, run Run) *action.Spec {
	return shared("security", "Harden the switch: keep only the read-only SNMP community of the "+
		"configuration, disable vendor discovery protocols, limit broadcast storms and allow management only "+
		"from global.management, whose first address must be this host's. Then save.", config.LevelAdmin, nil,
		family, run)
}

// PortsSpec sets port descriptions.
func PortsSpec(family string, run Run) *action.Spec {
	return shared("ports", "Set port descriptions and save the startup configuration.", config.LevelWrite,
		[]action.Param{{
			Name: ParamDescriptions, Type: action.Lines, Required: true,
			Description: "One PORT|text line per port, PORT as interfaces names it (such as 9|Uplink); an empty " +
				"text removes the description.",
		}}, family, run)
}

// ClockSpec compares the switch clock with this host's.
func ClockSpec(family string, run Run) *action.Spec {
	return uniform.ClockSpec(config.KindSwitch, []string{family}, " Switches: TP-Link legacy by the time page "+
		"of the web, the others by the console (show system-time, show clock, the current time of show "+
		"version, show time or the System Time of show switch), so the margin includes the console pauses. "+
		"The rule is read on D-Link DGS-1210 from the time zone page of the web, on TP-Link legacy from the "+
		"time and summer time pages and on TP-Link newer from show system-time ntp and dst.", run)
}

// ConsoleClock reads the clock from the answer to command in the console transcript read returns, and shows
// it with the difference from this host's clock.
func ConsoleClock(ctx context.Context, req *action.Request, command string,
	read func(context.Context) (string, error),
) error {
	return ConsoleClockAndRule(ctx, req, command, read, nil)
}

// ConsoleClockAndRule reads the clock as ConsoleClock does and then, when rule is given, compares the time zone
// and summer time of the switch with those its time function sets.
func ConsoleClockAndRule(ctx context.Context, req *action.Request, command string,
	read func(context.Context) (string, error), rule func(context.Context) (uniform.Rule, error),
) error {
	reading, err := uniform.ReadClock(ctx, func(ctx context.Context) (uniform.Answer, error) {
		transcript, err := read(ctx)
		if err != nil {
			return uniform.Answer{}, err
		}

		// From the echo of the command on, so the login banner, which may carry dates, is left out.
		if _, rest, found := strings.CutLast(transcript, command); command != "" && found {
			transcript = rest
		}

		return uniform.FindClock(transcript, time.Now())
	})
	if err != nil {
		return err
	}

	if rule != nil {
		uniform.ReadRule(ctx, &reading, rule)
	}

	uniform.PrintClock(req, &reading)

	return nil
}

// RebootSpec reboots without saving.
func RebootSpec(family string, run Run) *action.Spec {
	return uniform.RebootSpec(config.KindSwitch, []string{family}, "", run)
}

// Port parses one PORT|text line of the ports function into the port and its description.
func Port(line string) (string, string, error) {
	name, description, found := strings.Cut(line, "|")
	name = strings.TrimSpace(name)

	if !found || name == "" || strings.ContainsAny(description, "\r\n\"") {
		return "", "", fmt.Errorf("%w: %q is not a PORT|text line (text without quotes or line breaks)",
			action.ErrArguments, line)
	}

	return name, strings.TrimSpace(description), nil
}

// webPage finds the start of a web page, which may follow a line of text.
var webPage = regexp.MustCompile(`(?i)^\s*<|<html|<!doctype`)

// WebPage tells whether data, taken for the configuration of a switch, is a web page such as its login or an error.
func WebPage(data []byte) bool {
	const start = 200

	return webPage.Match(data[:min(len(data), start)])
}

// ReadRestore is uniform.ReadRestore without the web pages that switches answer in place of a backup.
func ReadRestore(req *action.Request) ([]byte, error) {
	data, err := uniform.ReadRestore(req)
	if err != nil {
		return nil, err
	}

	if WebPage(data) {
		return nil, fmt.Errorf("%w: %s is a web page, not a configuration", action.ErrArguments,
			req.Args.String(uniform.ParamFile))
	}

	return data, nil
}

// FirmwareSpec upgrades the firmware.
func FirmwareSpec(family string, run Run) *action.Spec {
	return shared("firmware", "Upgrade the firmware through the web. D-Link DGS-1210: writes the image not in "+
		"use, checks it has version, boots from it and reboots, keeping the old one as fallback. TP-Link "+
		"legacy: only when the hardware string matches exactly; take a backup first. MikroTik CSS106: require "+
		"matching hardware, a newer version and its .sha256 file alongside the image in backups. Save a backup "+
		"before loading primary firmware, upgrading and checking the running version.", config.LevelAdmin,
		[]action.Param{
			{Name: ParamImage, Description: "Firmware file on this host.", Type: action.String, Required: true},
			{
				Name: ParamVersion, Description: "Version the image carries (D-Link DGS-1210 and SwOS).",
				Type: action.String, Required: false,
			},
			{
				Name:        "hardware",
				Description: "Exact hardware string the switch must report (TP-Link legacy and SwOS).",
				Type:        action.String,
				Required:    false,
			},
		}, family, run)
}

// Required returns the value of a parameter this family needs although the shared function does not.
func Required(req *action.Request, name string) (string, error) {
	value := req.Args.String(name)
	if value == "" {
		return "", fmt.Errorf("%w: %s needs %s on %s", action.ErrArguments, req.Name, name, req.Family)
	}

	return value, nil
}

// JSONText reads a field from a decoded switch reply. A missing or null field is empty, and numbers
// keep their exact spelling when sent back in a form.
func JSONText(raw jsontext.Value) string {
	kind := raw.Kind()
	if kind == jsontext.KindNull {
		return ""
	}

	if kind == jsontext.KindString {
		var text string
		if json.Unmarshal(raw, &text) == nil {
			return text
		}
	}

	return string(raw)
}

var longHex = regexp.MustCompile(`[0-9A-F]{32,}`)

// Brief returns the start of a device answer on one line, with session tokens hidden.
func Brief(text string, limit int) string {
	text = longHex.ReplaceAllString(OneLine(text), "<G>")
	if len(text) > limit {
		return text[:limit]
	}

	return text
}

var newlines = regexp.MustCompile(`[\r\n]+`)

// OneLine joins the lines of text, dropping every line break.
func OneLine(text string) string { return newlines.ReplaceAllString(text, "") }

// PrintPorts enriches a switch's native port list without making SNMP a prerequisite for listing it.
func PrintPorts(ctx context.Context, req *action.Request, ports []uniform.Port) error {
	return snmpports.PrintPorts(ctx, req, ports)
}
