package dgs2000

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/device/switches"
	"github.com/inode64/netbrida/internal/device/uniform"
)

const (
	webPort = "80"
	// Medium types of the port tables.
	copper = "1"
	fiber  = "2"
	// enabled is the value of an enabled setting in the RPC answers, as portCtrlAdminState and
	// sysSNMPGlobalState; disabled is 2.
	enabled  = "1"
	disabled = "2"
	// linkDown is the portCtrlLinkStatus of a port without link; portDisabled the portCtrlSpeed of a port
	// shut down from the Port Settings page.
	linkDown     = "1"
	portDisabled = "7"
	// ticksPerSecond is the unit of sysUpTime, hundredths of a second.
	ticksPerSecond   = 100
	secondsPerMinute = 60
	secondsPerHour   = 3600
	secondsPerDay    = 86400
	minutesPerHour   = 60
	hoursPerDay      = 24
)

var (
	// portArgument is a port as ports takes it: 5, or 25(C) and 25(F) for the copper and fiber media of a
	// combo port.
	portArgument = regexp.MustCompile(`^(\d+)(?:\(([CcFf])\))?$`)
	// consoleText is a description the console takes inside quotes: printable ASCII.
	consoleText = regexp.MustCompile(`^[\x20-\x7e]*$`)
	// rejected are the answers of the console to a command it did not take.
	rejected = regexp.MustCompile(`Fail|rror|Invalid|Next possible completions|Available commands`)
)

// value is a field of an RPC answer: the switch sends numbers as text, but a number must read the same.
type value string

// UnmarshalJSON takes a JSON string or number.
func (v *value) UnmarshalJSON(data []byte) error {
	var text string
	if json.Unmarshal(data, &text) == nil {
		*v = value(text)

		return nil
	}

	var number json.Number

	err := json.Unmarshal(data, &number)
	if err != nil {
		return fmt.Errorf("%w: %s is neither text nor a number", switches.ErrUnexpected, data)
	}

	*v = value(number.String())

	return nil
}

// interfaces lists the ports as the Port Settings and Port Description pages read them, by CommonGet.
func interfaces(ctx context.Context, req *action.Request) error {
	return with(ctx, req, func(session *Session) error {
		controls, err := session.Read(ctx, "portCtrlEntry")
		if err != nil {
			return err
		}

		descriptions, err := session.Read(ctx, "portDescriptionEntry")
		if err != nil {
			return err
		}

		ports, err := Ports(controls, descriptions)
		if err != nil {
			return err
		}

		return switches.PrintPorts(ctx, req, ports)
	})
}

// Ports joins the answers of portCtrlEntry and portDescriptionEntry by port and medium. A port with both
// media is a combo port and its rows are named N(C) and N(F), as the console does; a port with only fiber is
// N(F). A port is disabled when portCtrlAdminState is 2 or portCtrlSpeed is 7 (Disabled in the page).
func Ports(controls, descriptions string) ([]uniform.Port, error) {
	var (
		controlReply struct {
			Result []map[string]value `json:"result"`
		}
		descriptionReply struct {
			Result []map[string]value `json:"result"`
		}
	)

	err := json.Unmarshal([]byte(controls), &controlReply)
	if err != nil || len(controlReply.Result) == 0 {
		return nil, fmt.Errorf("%w: portCtrlEntry answers %s", switches.ErrUnexpected, outcome(controls))
	}

	err = json.Unmarshal([]byte(descriptions), &descriptionReply)
	if err != nil {
		return nil, fmt.Errorf("%w: portDescriptionEntry answers %s", switches.ErrUnexpected,
			outcome(descriptions))
	}

	media := map[value]int{}
	texts := map[[2]value]string{}

	for _, row := range descriptionReply.Result {
		key := [2]value{row["portDescIndex"], row["portDescMediumType"]}
		texts[key] = string(row["portDescString"])
		media[key[0]]++
	}

	controlMedia := map[value]int{}
	for _, row := range controlReply.Result {
		controlMedia[row["portCtrlIndex"]]++
	}

	ports := make([]uniform.Port, 0, len(controlReply.Result))

	for _, row := range controlReply.Result {
		index, medium := row["portCtrlIndex"], row["portCtrlMediumType"]
		combo := media[index] > 1 || controlMedia[index] > 1
		port := uniform.Port{
			Connection: map[value]string{copper: "copper", fiber: "fiber"}[medium],
			Name:       portName(string(index), string(medium), combo), Status: uniform.StatusDown, Speed: "",
			Description: texts[[2]value{index, medium}],
		}

		switch {
		case row["portCtrlAdminState"] == disabled || row["portCtrlSpeed"] == portDisabled:
			port.Status = uniform.StatusDisabled
		case row["portCtrlLinkStatus"] != linkDown && row["portCtrlLinkStatus"] != "":
			port.Status, port.Speed = uniform.StatusUp, linkSpeed(row["portCtrlLinkStatus"])
		}

		ports = append(ports, port)
	}

	return ports, nil
}

// linkSpeed is the speed of a portCtrlLinkStatus, as GetLinkText of the Port Settings page names it.
func linkSpeed(status value) string {
	switch status {
	case "2":
		return "1000M"
	case "3", "4":
		return "100M"
	case "5", "6":
		return "10M"
	default:
		return ""
	}
}

func portName(index, medium string, combo bool) string {
	switch {
	case combo && medium == copper:
		return index + "(C)"
	case medium == fiber:
		return index + "(F)"
	default:
		return index
	}
}

// uptime shows the name, model and firmware of sysDevInfo, which the System Settings page reads, and the
// time running of sysUpTime, by CommonGet.
func uptime(ctx context.Context, req *action.Request) error {
	return with(ctx, req, func(session *Session) error {
		device, err := session.Read(ctx, "sysDevInfo")
		if err != nil {
			return err
		}

		clock, err := session.Read(ctx, "system")
		if err != nil {
			return err
		}

		system, err := System(device, clock)
		if err != nil {
			return err
		}

		uniform.PrintSystem(req, system)

		return nil
	})
}

// System reads the answers of sysDevInfo and system; sysUpTime counts hundredths of a second.
func System(device, clock string) (uniform.System, error) {
	var (
		deviceReply struct {
			Result map[string]value `json:"result"`
		}
		clockReply struct {
			Result map[string]value `json:"result"`
		}
	)

	err := json.Unmarshal([]byte(clock), &clockReply)

	ticks, convertErr := strconv.ParseInt(string(clockReply.Result["sysUpTime"]), 10, 64)
	if err != nil || convertErr != nil {
		return uniform.System{}, fmt.Errorf("%w: system answers %s", switches.ErrUnexpected, outcome(clock))
	}

	// The name, model and firmware are a bonus: without them the time running is still worth showing.
	_ = json.Unmarshal([]byte(device), &deviceReply) //nolint:errcheck // Empty fields are left out.

	seconds := ticks / ticksPerSecond

	return uniform.System{
		Name: string(deviceReply.Result["sysSwitchName"]), Model: string(deviceReply.Result["sysDeviceType"]),
		Serial: "", Firmware: string(deviceReply.Result["sysFirmwareVersion"]),
		Uptime: fmt.Sprintf("%dd %dh %dm %ds", seconds/secondsPerDay, seconds/secondsPerHour%hoursPerDay,
			seconds/secondsPerMinute%minutesPerHour, seconds%secondsPerMinute),
	}, nil
}

// snmp enables (enable snmp) or disables (disable snmp) the agent through the telnet console when asked, saves
// through the web, and shows sysSNMPGlobalState as the SNMP Global Settings page reads it.
func snmp(ctx context.Context, req *action.Request) error {
	state, err := uniform.State(req)
	if err != nil {
		return err
	}

	if state != uniform.StateShow {
		err = change(ctx, req, []string{state + " snmp", logoutCommand})
		if err != nil {
			return err
		}
	}

	return with(ctx, req, func(session *Session) error {
		return session.snmpResult(ctx, req, state)
	})
}

// snmpResult saves after a change and shows the resulting state, which must be the one asked for.
func (s *Session) snmpResult(ctx context.Context, req *action.Request, state string) error {
	if state != uniform.StateShow {
		err := s.Save(ctx)
		if err != nil {
			return fmt.Errorf("save: %w", err)
		}

		req.Printf("%s: configuration saved", req.Name)
	}

	answer, err := s.Read(ctx, "companySNMP")
	if err != nil {
		return err
	}

	current, err := SNMPState(answer)
	if err != nil {
		return err
	}

	req.Printf("%s: SNMP %s", req.Name, current)

	if state != uniform.StateShow && current != state+"d" {
		return fmt.Errorf("%w: SNMP is %s after %s", switches.ErrUnexpected, current, state)
	}

	return nil
}

// SNMPState reads sysSNMPGlobalState of the companySNMP answer: enabled or disabled.
func SNMPState(answer string) (string, error) {
	var reply struct {
		Result map[string]value `json:"result"`
	}

	err := json.Unmarshal([]byte(answer), &reply)

	switch state := reply.Result["sysSNMPGlobalState"]; {
	case err != nil:
	case state == enabled:
		return "enabled", nil
	case state == disabled:
		return "disabled", nil
	}

	return "", fmt.Errorf("%w: companySNMP answers %s", switches.ErrUnexpected, outcome(answer))
}

// ports sets the description of each port through the telnet console and saves through the web.
func ports(ctx context.Context, req *action.Request) error {
	commands, err := PortCommands(req.Args.Lines(switches.ParamDescriptions))
	if err != nil {
		return err
	}

	err = change(ctx, req, commands)
	if err != nil {
		return err
	}

	return with(ctx, req, func(session *Session) error {
		err := session.Save(ctx)
		if err != nil {
			return fmt.Errorf("save: %w", err)
		}

		req.Printf("%s: configuration saved", req.Name)

		return nil
	})
}

// PortCommands are the console commands for PORT|text lines, as the configuration of the switch writes them:
// config ports 5 description "text", with medium_type fiber for N(F). An empty text leaves "", as the
// configuration lists ports without one.
func PortCommands(lines []string) ([]string, error) {
	if len(lines) == 0 {
		return nil, fmt.Errorf("%w: no PORT|text lines", action.ErrArguments)
	}

	commands := make([]string, 0, len(lines)+1)

	for _, line := range lines {
		name, text, err := switches.Port(line)
		if err != nil {
			return nil, err
		}

		found := portArgument.FindStringSubmatch(name)
		if found == nil {
			return nil, fmt.Errorf("%w: %q is not a port such as 5, 25(C) or 25(F)", action.ErrArguments, name)
		}

		if !consoleText.MatchString(text) {
			return nil, fmt.Errorf("%w: the description of %s goes into a console command: printable ASCII",
				action.ErrArguments, name)
		}

		medium := ""
		if strings.EqualFold(found[2], "F") {
			medium = " medium_type fiber"
		}

		commands = append(commands, "config ports "+found[1]+medium+` description "`+text+`"`)
	}

	return append(commands, logoutCommand), nil
}

// change sends commands that each answer Success to the console, shows the commands and answers, and fails
// unless every one succeeded; nothing is saved then.
func change(ctx context.Context, req *action.Request, commands []string) error {
	output, err := console(ctx, req, commands)

	for line := range strings.Lines(output) {
		if shownLines.MatchString(line) || rejected.MatchString(line) {
			req.Printf("%s", strings.TrimRight(line, "\r\n"))
		}
	}

	// Every command but the logout answers Success.
	return accepted(output, len(commands)-1, err)
}

// accepted fails unless the answers in output carry a Success for each of count commands and no refusal, with
// the error of the console session when there was one.
func accepted(output string, count int, err error) error {
	answers := switches.Answers(output)
	if strings.Count(answers, "Success") >= count && !rejected.MatchString(answers) {
		return nil
	}

	if err != nil {
		return fmt.Errorf("%w: the console did not take every command, nothing saved: %w",
			switches.ErrUnexpected, err)
	}

	return fmt.Errorf("%w: the console did not take every command, nothing saved", switches.ErrUnexpected)
}

// backup downloads the configuration the switch boots next, as Backup by HTTP does.
func backup(ctx context.Context, req *action.Request) error {
	return with(ctx, req, func(session *Session) error {
		configID, data, err := session.Backup(ctx)
		if err != nil {
			return err
		}

		path, err := uniform.SaveBackup(req, ".cfg", data)
		if err != nil {
			return err
		}

		req.Printf("%s: configuration %s (%d bytes) -> %s", req.Name, configID, len(data), path)

		return nil
	})
}

// restore loads a backup into the configuration the switch boots next, as Restore by HTTP does; the switch
// runs it from its next start.
func restore(ctx context.Context, req *action.Request) error {
	data, err := uniform.ReadRestore(req)
	if err != nil {
		return err
	}

	return with(ctx, req, func(session *Session) error {
		configID, err := session.Restore(ctx, req.Args.String(uniform.ParamFile), data)
		if err != nil {
			return err
		}

		req.Printf("%s: %d bytes loaded into configuration %s, the one it boots from; it applies them when it "+
			"starts again: reboot to run them", req.Name, len(data), configID)

		return nil
	})
}

// reboot restarts as Reboot System does, without saving, and waits until the web answers again. The session
// is not closed: it ends with the reboot.
func reboot(ctx context.Context, req *action.Request) error {
	conn, err := switches.Open(ctx, req, Family())
	if err != nil {
		return err
	}

	session, isDGS := conn.Session.(*Session)
	if !isDGS {
		_ = conn.Close(ctx) //nolint:errcheck // The mismatch is the error to report.

		return fmt.Errorf("%w: not a DGS-2000 session", switches.ErrUnexpected)
	}

	answer, err := session.Reboot(ctx)
	if errors.Is(err, switches.ErrUnexpected) {
		_ = conn.Close(ctx) //nolint:errcheck // The reboot error is the one to report.

		return err
	}

	if err != nil {
		// The switch may close the connection as it goes down; waiting tells.
		answer = err.Error()
	}

	req.Printf("%s: reboot (%s): %s", req.Name, time.Now().Format(time.TimeOnly), switches.Brief(answer, briefLength))

	return switches.WaitBack(ctx, req, webPort)
}
