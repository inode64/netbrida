package fsies3110

import (
	"context"
	"fmt"
	"regexp"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/device/switches"
	"github.com/inode64/netbrida/internal/device/uniform"
)

const (
	webPort       = "80"
	consolePause  = 3 * time.Second
	configFile    = "startup-config"
	pagingOff     = "terminal length 0"
	showConfig    = "show running-config"
	showSNMP      = "show snmp"
	showClock     = "show clock"
	reloadCommand = "reload cold"
	saveConfig    = "copy running-config startup-config"
)

var (
	// consoleError matches the errors ICLI prints; "% Saving ..." of copy is not one.
	consoleError = regexp.MustCompile(`(?m)^% (?:Invalid|Incomplete|Ambiguous|Error|Fail|No such)[^\n]*`)
	// statusLine is a row of show interface * status: the port, its mode and, last, the link (Down or a
	// speed such as 1Gfdx).
	statusLine = regexp.MustCompile(
		`(?m)^[ \t]*(\S*Ethernet \d+/\d+)[ \t]+(enabled|disabled)[ \t].*?(\S+)[ \t]*$`,
	)
	interfaceLine   = regexp.MustCompile(`^interface (\S*Ethernet \d+/\d+)\s*$`)
	descriptionLine = regexp.MustCompile(`^ description (.*?)\s*$`)
	portName        = regexp.MustCompile(`^[0-9A-Za-z.]*Ethernet \d+/\d+$`)
	snmpMode        = regexp.MustCompile(`(?m)^[ \t]*SNMP Mode[ \t]*:[ \t]*(\S+)`)
	versionField    = regexp.MustCompile(
		`(?m)^[ \t]*(System Name|System Uptime|Version|Product)[ \t]*:[ \t]*(.*?)[ \t]*$`,
	)
)

// Specs returns the FS IES3110 functions. There is no restore: the console copies a configuration only from
// flash or a TFTP server, which netbrida does not run, and the fields of the upload page of the web could not
// be read from a switch.
func Specs() []*action.Spec {
	family := switches.FSIES3110

	return []*action.Spec{
		switches.BackupSpec(family, backup),
		switches.InterfacesSpec(family, interfaces),
		switches.UptimeSpec(family, uptime),
		switches.ClockSpec(family, func(ctx context.Context, req *action.Request) error {
			return switches.ConsoleClock(ctx, req, showClock, func(ctx context.Context) (string, error) {
				return console(ctx, req, showClock)
			})
		}),
		switches.SNMPSpec(family, snmp),
		switches.PortsSpec(family, ports),
		switches.PortStateSpec(family, portState),
		switches.RebootSpec(family, reboot),
	}
}

// console runs commands with paging off and fails on the errors the console prints.
func console(ctx context.Context, req *action.Request, commands ...string) (string, error) {
	transcript, err := switches.Transcript(ctx, req, append([]string{pagingOff}, commands...), "", consolePause)
	if err != nil {
		return "", err
	}

	return transcript, consoleErrors(transcript)
}

func consoleErrors(transcript string) error {
	problems := consoleError.FindAllString(transcript, -1)
	if len(problems) == 0 {
		return nil
	}

	return fmt.Errorf("%w: %s", switches.ErrUnexpected, strings.Join(problems, "; "))
}

// after returns the part of transcript from the last echo of command, so a listing is not mixed with what
// was typed before it.
func after(transcript, command string) string {
	if _, answer, found := strings.CutLast(transcript, command); found {
		return answer
	}

	return transcript
}

// interfaces lists show interface * status with the descriptions of the running configuration, which that
// listing lacks.
func interfaces(ctx context.Context, req *action.Request) error {
	transcript, err := console(ctx, req, "show interface * status", showConfig)
	if err != nil {
		return err
	}

	list, err := portList(transcript)
	if err != nil {
		return err
	}

	return switches.PrintPorts(ctx, req, list)
}

func portList(transcript string) ([]uniform.Port, error) {
	texts, err := descriptions(transcript)
	if err != nil {
		return nil, err
	}

	rows := statusLine.FindAllStringSubmatch(transcript, -1)
	if len(rows) == 0 {
		return nil, fmt.Errorf("%w: no port in show interface * status", switches.ErrUnexpected)
	}

	list := make([]uniform.Port, 0, len(rows))

	for _, row := range rows {
		port := uniform.Port{
			Connection:  "",
			Name:        row[1],
			Status:      uniform.StatusDown,
			Speed:       "",
			Description: texts[row[1]],
		}

		switch {
		case row[2] == "disabled":
			port.Status = uniform.StatusDisabled
		case !strings.EqualFold(row[3], "down"):
			port.Status, port.Speed = uniform.StatusUp, row[3]
		}

		list = append(list, port)
	}

	return list, nil
}

// descriptions reads the description of each interface block of the running configuration transcript ends with. One
// that did not arrive whole is an error: the ports it lacks would pass for ports without a description.
func descriptions(transcript string) (map[string]string, error) {
	config := after(transcript, showConfig)
	if !endLine.MatchString(config) {
		return nil, fmt.Errorf("%w: %s did not arrive whole", switches.ErrUnexpected, showConfig)
	}

	texts := map[string]string{}
	current := ""

	for line := range strings.Lines(config) {
		line = strings.TrimRight(line, "\r\n")

		if match := interfaceLine.FindStringSubmatch(line); match != nil {
			current = match[1]

			continue
		}

		if !strings.HasPrefix(line, " ") {
			current = ""

			continue
		}

		if match := descriptionLine.FindStringSubmatch(line); match != nil && current != "" {
			texts[current] = match[1]
		}
	}

	return texts, nil
}

// uptime reads show version; Version is the first one, of the active image.
func uptime(ctx context.Context, req *action.Request) error {
	transcript, err := console(ctx, req, "show version")
	if err != nil {
		return err
	}

	info := system(transcript)
	if info.Uptime == "" {
		return fmt.Errorf("%w: no System Uptime in show version", switches.ErrUnexpected)
	}

	uniform.PrintSystem(req, info)

	return nil
}

func system(transcript string) uniform.System {
	fields := map[string]string{}

	for _, match := range versionField.FindAllStringSubmatch(transcript, -1) {
		if _, seen := fields[match[1]]; !seen {
			fields[match[1]] = match[2]
		}
	}

	return uniform.System{
		Name: fields["System Name"], Model: fields["Product"], Serial: "", Firmware: fields["Version"],
		Uptime: fields["System Uptime"],
	}
}

// snmp turns the agent on with snmp-server and off with no snmp-server, which keep the communities, and
// saves; it changes nothing when the agent is already as asked.
func snmp(ctx context.Context, req *action.Request) error {
	state, err := uniform.State(req)
	if err != nil {
		return err
	}

	transcript, err := console(ctx, req, showSNMP)
	if err != nil {
		return err
	}

	mode, err := agentMode(transcript)
	if err != nil {
		return err
	}

	if state != uniform.StateShow && mode != switches.EnabledText(state == uniform.StateEnable) {
		transcript, err = console(ctx, req, snmpCommands(state == uniform.StateEnable)...)
		if err != nil {
			return err
		}

		mode, err = agentMode(transcript)
		if err != nil {
			return err
		}

		err = switches.VerifySNMP(state, mode)
		if err != nil {
			return err
		}
	}

	req.Printf("%s: SNMP %s", req.Name, mode)

	return nil
}

func snmpCommands(enable bool) []string {
	command := "no snmp-server"
	if enable {
		command = "snmp-server"
	}

	return []string{"configure terminal", command, "end", saveConfig, showSNMP}
}

// agentMode reads SNMP Mode from the last show snmp of the transcript.
func agentMode(transcript string) (string, error) {
	match := snmpMode.FindStringSubmatch(after(transcript, showSNMP))
	if match == nil {
		return "", fmt.Errorf("%w: no SNMP Mode in show snmp", switches.ErrUnexpected)
	}

	return strings.ToLower(match[1]), nil
}

// ports sets each description in interface configuration (no description removes it), saves and checks the
// running configuration.
func ports(ctx context.Context, req *action.Request) error {
	commands, wanted, err := portCommands(req.Args.Lines(switches.ParamDescriptions))
	if err != nil {
		return err
	}

	transcript, err := console(ctx, req, commands...)
	if err != nil {
		return err
	}

	texts, err := descriptions(transcript)
	if err != nil {
		return err
	}

	for _, item := range wanted {
		req.Printf("%s: %s %q", req.Name, item[0], texts[item[0]])

		if texts[item[0]] != item[1] {
			return fmt.Errorf("%w: %s has %q, not %q", switches.ErrUnexpected, item[0], texts[item[0]], item[1])
		}
	}

	req.Printf("%s: configuration saved", req.Name)

	return nil
}

// portCommands returns the console commands for PORT|text lines and the port and text pairs they set. A ?
// would make the console show help instead of taking the text.
func portCommands(lines []string) ([]string, [][2]string, error) {
	commands := []string{"configure terminal"}
	wanted := make([][2]string, 0, len(lines))

	for _, line := range lines {
		port, text, err := switches.Port(line)
		if err != nil {
			return nil, nil, err
		}

		if !portName.MatchString(port) || strings.Contains(text, "?") {
			return nil, nil, fmt.Errorf("%w: %q needs a port as interfaces names it (GigabitEthernet 1/1) and a "+
				"text without ?", action.ErrArguments, line)
		}

		set := "no description"
		if text != "" {
			set = "description " + text
		}

		commands = append(commands, "interface "+port, set, "exit")
		wanted = append(wanted, [2]string{port, text})
	}

	return append(commands, "end", saveConfig, showConfig), wanted, nil
}

// backup downloads the startup configuration as Configuration Download of the web does.
func backup(ctx context.Context, req *action.Request) error {
	return with(ctx, req, func(session *Session) error {
		data, err := session.download(ctx, configFile)
		if err != nil {
			return err
		}

		if !endLine.Match(data) {
			return fmt.Errorf("%w: the startup configuration does not download whole", switches.ErrUnexpected)
		}

		path, err := uniform.SaveBackup(req, "-"+configFile, data)
		if err != nil {
			return err
		}

		req.Printf("%s: %s -> %s (%d bytes)", req.Name, configFile, path, len(data))

		return nil
	})
}

// reboot sends reload cold, which does not save, and waits for the web to leave and come back.
func reboot(ctx context.Context, req *action.Request) error {
	transcript, err := switches.Transcript(ctx, req, []string{reloadCommand}, "", consolePause)

	refused := reloadError(transcript, err)
	if refused != nil {
		return refused
	}

	if err != nil {
		req.Printf("%s: reload (%s): %v", req.Name, time.Now().Format(time.TimeOnly), err)
	} else {
		req.Printf("%s: reload (%s)", req.Name, time.Now().Format(time.TimeOnly))
	}

	return switches.WaitBack(ctx, req, webPort)
}

// reloadError tells why the switch did not take the reload. The console may drop as the switch goes down, so the
// error of a session that sent it is none: waiting tells.
func reloadError(transcript string, err error) error {
	if err != nil && !strings.Contains(transcript, reloadCommand) {
		return err
	}

	return consoleErrors(transcript)
}

// with opens a web session, runs work and logs out.
func with(ctx context.Context, req *action.Request, work func(*Session) error) error {
	return switches.WithSession(ctx, req, Family(), work)
}
