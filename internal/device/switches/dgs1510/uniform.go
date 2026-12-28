package dgs1510

import (
	"context"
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
	webPort   = "80"
	pagingOff = "terminal length 0"
	// saveCommand saves; it asks for a y and takes about 10 s, which two empty lines after it wait for.
	saveCommand = "copy running-config startup-config"
	logout      = "logout"
	showClock   = "show clock"
	configure   = "configure terminal"
	showSNMP    = "show snmp-server"
	// disabledAdmin is the Administrative column of a shut down port.
	disabledAdmin    = "disabled"
	statusTypeColumn = 5
)

var (
	ethernetPort = regexp.MustCompile(`^eth\d+/\d+/\d+$`)
	// portArgument is a port as ports takes it: eth1/0/5, 1/0/5 or 5 (unit 1, slot 0).
	portArgument = regexp.MustCompile(`^(?:eth)?(?:(\d+)/(\d+)/)?(\d+)$`)
	// consoleText is a description the console takes as typed: printable ASCII without "?", which asks for
	// help as soon as it is typed.
	consoleText    = regexp.MustCompile(`^[\x20-\x3e\x40-\x7e]*$`)
	moduleRow      = regexp.MustCompile(`(?m)^[ \t]*\d+[ \t]+(\S+)[ \t]+H/W:`)
	runtimeVersion = regexp.MustCompile(`Runtime:\s*(\S+)`)
	unitUptime     = regexp.MustCompile(`\b(\d+)DT(\d+)H(\d+)M(\d+)S\b`)
	snmpName       = regexp.MustCompile(`(?m)^Name\s*:[ \t]*(.*?)\s*$`)
	snmpServer     = regexp.MustCompile(`(?m)^SNMP Server\s*:\s*(\w+)`)
	// changeLines are the lines of a change worth showing: the commands as the console echoes them, the
	// failures and the end of the save.
	changeLines = regexp.MustCompile(`#\S|ERROR|Invalid|Incomplete|Done`)
)

// interfaces lists the ethernet ports of show interfaces description, with the speed of show interfaces
// status, through the telnet console.
func interfaces(ctx context.Context, req *action.Request) error {
	output, err := console(ctx, req, []string{
		pagingOff, "show interfaces status", "show interfaces description", logout,
	}, readPause)

	ports, err := listed(output, err)
	if err != nil {
		return err
	}

	return switches.PrintPorts(ctx, req, ports)
}

// listed is Ports of a session that ended with err. The close at logout is no error: with one, the listing may be
// cut.
func listed(output string, err error) ([]uniform.Port, error) {
	if err != nil {
		return nil, err
	}

	ports := Ports(output)
	if len(ports) == 0 {
		return nil, fmt.Errorf("%w: no ports in show interfaces description", switches.ErrUnexpected)
	}

	return ports, nil
}

// Ports reads the ethernet ports of show interfaces description, whose Description column starts where its
// header does, with the speed show interfaces status gives them before; the speed is left out of ports
// without link.
func Ports(transcript string) []uniform.Port {
	speeds := map[string]string{}
	connections := map[string]string{}
	column := -1

	var ports []uniform.Port

	for line := range strings.Lines(transcript) {
		line = strings.TrimRight(line, "\r\n")
		fields := strings.Fields(line)

		switch {
		case len(fields) > 3 && fields[0] == "Interface" && strings.Contains(line, "Description"):
			column = strings.Index(line, "Description")
		case len(fields) < 3 || !ethernetPort.MatchString(fields[0]): // Port, status and administrative state.
		case column < 0:
			// Port, Status, VLAN, Duplex, Speed, Type.
			if len(fields) > 4 { //nolint:mnd // The speed is the fifth column.
				speeds[fields[0]] = speed(fields[4])
				if len(fields) > statusTypeColumn {
					connections[fields[0]] = fields[statusTypeColumn]
				}
			}
		default:
			port := describedPort(line, fields, column, speeds)
			port.Connection = connections[fields[0]]
			ports = append(ports, port)
		}
	}

	return ports
}

func describedPort(line string, fields []string, column int, speeds map[string]string) uniform.Port {
	port := uniform.Port{Connection: "", Name: fields[0], Status: uniform.StatusDown, Speed: "", Description: ""}

	switch {
	case fields[2] == disabledAdmin:
		port.Status = uniform.StatusDisabled
	case fields[1] == uniform.StatusUp:
		port.Status, port.Speed = uniform.StatusUp, speeds[fields[0]]
	}

	if len(line) > column {
		port.Description = strings.TrimSpace(line[column:])
	}

	return port
}

// speed turns the Speed column (a-1000, a-10G, 100, auto) into 1000M, 10G or 100M; auto has no speed.
func speed(text string) string {
	text = strings.TrimPrefix(text, "a-")
	if text == "auto" {
		return ""
	}

	_, err := strconv.Atoi(text)
	if err == nil {
		return text + "M"
	}

	return text
}

// uptime shows the name, model, firmware and time running from show version, show unit and show
// snmp-server, through the telnet console.
func uptime(ctx context.Context, req *action.Request) error {
	output, err := console(ctx, req, []string{
		pagingOff, "show version", "show unit", showSNMP, logout,
	}, readPause)
	if err != nil {
		return err
	}

	system := System(output)
	if system.Uptime == "" {
		return fmt.Errorf("%w: no Up Time in show unit", switches.ErrUnexpected)
	}

	uniform.PrintSystem(req, system)

	return nil
}

// System reads the module name and Runtime version of show version, the Up Time of show unit (3DT14H39M13S)
// and the Name of show snmp-server.
func System(transcript string) uniform.System {
	system := uniform.System{Name: "", Model: "", Serial: "", Firmware: "", Uptime: ""}

	if found := moduleRow.FindStringSubmatch(transcript); found != nil {
		system.Model = found[1]
	}

	if found := runtimeVersion.FindStringSubmatch(transcript); found != nil {
		system.Firmware = found[1]
	}

	if found := unitUptime.FindStringSubmatch(transcript); found != nil {
		system.Uptime = found[1] + "d " + found[2] + "h " + found[3] + "m " + found[4] + "s"
	}

	if found := snmpName.FindStringSubmatch(transcript); found != nil {
		system.Name = found[1]
	}

	return system
}

// snmp shows the SNMP Server line of show snmp-server, after enabling (snmp-server) or disabling (no
// snmp-server) the agent and saving when asked, through the telnet console.
func snmp(ctx context.Context, req *action.Request) error {
	state, err := uniform.State(req)
	if err != nil {
		return err
	}

	pause := readPause
	if state != uniform.StateShow {
		pause = configPause
	}

	output, err := console(ctx, req, SNMPCommands(state), pause)

	if state != uniform.StateShow {
		show(req, output, changeLines)

		err = saved(output, err)
		if err != nil {
			return err
		}
	}

	current := SNMPState(output)
	if current == "" {
		if err != nil {
			return err
		}

		return fmt.Errorf("%w: no SNMP Server line in show snmp-server", switches.ErrUnexpected)
	}

	req.Printf("%s: SNMP %s", req.Name, current)

	if state != uniform.StateShow && current != state+"d" {
		return fmt.Errorf("%w: SNMP is %s after %s", switches.ErrUnexpected, current, state)
	}

	return nil
}

// SNMPCommands are the console commands that show the agent state, after changing and saving it unless state
// is show.
func SNMPCommands(state string) []string {
	var change string

	switch state {
	case uniform.StateEnable:
		change = "snmp-server"
	case uniform.StateDisable:
		change = "no snmp-server"
	default:
		return []string{showSNMP, logout}
	}

	return []string{configure, change, "end", saveCommand, "y", "", "", showSNMP, logout}
}

// SNMPState is the last state show snmp-server reports, enabled or disabled.
func SNMPState(transcript string) string {
	found := snmpServer.FindAllStringSubmatch(transcript, -1)
	if len(found) == 0 {
		return ""
	}

	return strings.ToLower(found[len(found)-1][1])
}

// ports sets the description of each port, or removes it with no description, and saves, through the telnet
// console.
func ports(ctx context.Context, req *action.Request) error {
	commands, err := PortCommands(req.Args.Lines(switches.ParamDescriptions))
	if err != nil {
		return err
	}

	output, err := console(ctx, req, commands, configPause)

	show(req, output, changeLines)

	return saved(output, err)
}

// PortCommands are the console commands for PORT|text lines, PORT being eth1/0/5 as interfaces lists it,
// 1/0/5 or 5, ending with the save.
func PortCommands(lines []string) ([]string, error) {
	if len(lines) == 0 {
		return nil, fmt.Errorf("%w: no PORT|text lines", action.ErrArguments)
	}

	var commands []string

	for _, line := range lines {
		name, text, err := switches.Port(line)
		if err != nil {
			return nil, err
		}

		found := portArgument.FindStringSubmatch(name)
		if found == nil {
			return nil, fmt.Errorf("%w: %q is not a port such as eth1/0/5", action.ErrArguments, name)
		}

		if !consoleText.MatchString(text) {
			return nil, fmt.Errorf("%w: the description of %s goes into a console command: printable ASCII "+
				"without ?", action.ErrArguments, name)
		}

		unit, slot := found[1], found[2]
		if unit == "" {
			unit, slot = "1", "0"
		}

		set := "no description"
		if text != "" {
			set = "description " + text
		}

		// Each port leaves the configuration mode: the console stays in the port before one it refuses, which would
		// get its description.
		commands = append(commands, configure, "interface ethernet "+unit+"/"+slot+"/"+found[3], set, "end")
	}

	return append(commands, saveCommand, "y", "", "", logout), nil
}

// saved tells from the answers in a transcript that ends in copy running-config startup-config whether the
// switch took every command and saved: the console closes the connection at logout, so only the transcript
// tells.
func saved(output string, err error) error {
	answers := switches.Answers(output)
	if strings.Contains(answers, "Done") && !failedLines.MatchString(answers) {
		return nil
	}

	if err != nil {
		return fmt.Errorf("%w: the configuration was not saved cleanly: %w", switches.ErrUnexpected, err)
	}

	return fmt.Errorf("%w: the configuration was not saved cleanly", switches.ErrUnexpected)
}

// show writes the lines of output that match shown.
func show(req *action.Request, output string, shown *regexp.Regexp) {
	for line := range strings.Lines(output) {
		if shown.MatchString(line) {
			req.Printf("%s", strings.TrimRight(line, "\r\n"))
		}
	}
}

// backup downloads the startup configuration, as Configuration Backup to HTTP does.
func backup(ctx context.Context, req *action.Request) error {
	return with(ctx, req, func(session *Session) error {
		data, err := session.Backup(ctx)
		if err != nil {
			return err
		}

		path, err := uniform.SaveBackup(req, ".cfg", data)
		if err != nil {
			return err
		}

		req.Printf("%s: startup-config (%d bytes) -> %s", req.Name, len(data), path)

		return nil
	})
}

// restore loads a backup into the startup configuration, as Configuration Restore from HTTP does; the switch
// runs it from its next start.
func restore(ctx context.Context, req *action.Request) error {
	data, err := switches.ReadRestore(req)
	if err != nil {
		return err
	}

	return with(ctx, req, func(session *Session) error {
		notice, err := session.Restore(ctx, req.Args.String(uniform.ParamFile), data)
		if err != nil {
			return err
		}

		req.Printf("%s: %d bytes loaded into startup-config (the switch says: %s); it applies them when it "+
			"starts again: reboot to run them", req.Name, len(data), notice)

		return nil
	})
}

// reboot restarts without saving, as Reboot System with No does, and waits until the web answers again. The
// session is not closed: it ends with the reboot.
func reboot(ctx context.Context, req *action.Request) error {
	var answer string

	err := switches.Ending(ctx, req, Family(), func(session *Session) error {
		var err error

		answer, err = session.Reboot(ctx)
		if errors.Is(err, switches.ErrUnexpected) {
			return err
		}

		if err != nil {
			// The switch may close the connection as it goes down; waiting tells.
			answer = err.Error()
		}

		return nil
	})
	if err != nil {
		return err
	}

	req.Printf("%s: reboot without saving (%s): %s", req.Name, time.Now().Format(time.TimeOnly), answer)

	return switches.WaitBack(ctx, req, webPort)
}

// with opens a web session, runs work and logs out.
func with(ctx context.Context, req *action.Request, work func(*Session) error) error {
	return switches.WithSession(ctx, req, Family(), work)
}
