package dgs1510

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/device/switches"
	"github.com/inode64/netbrida/internal/transport/telnet"
)

const (
	loginWait = 3 * time.Second
	readPause = 3 * time.Second
	// configPause gives each command time; saving takes about 10 s, which the empty lines after it wait for.
	configPause = 5 * time.Second
	// sessionMargin covers the login and the close of a console session.
	sessionMargin = 30 * time.Second
)

var (
	terminalControl = regexp.MustCompile(`\x1b\[[0-9;]*[A-Za-z]`)
	address         = regexp.MustCompile(`^\d+(\.\d+){3}$`)
	consoleWord     = regexp.MustCompile(`^[\x21-\x7e]+$`)
	shownLines      = regexp.MustCompile(
		`ERROR|Invalid|Incomplete|Done|^\d+(\.\d+){3} |Current Time|Time Zone|Daylight|Recurring`,
	)
	failedLines = regexp.MustCompile(`ERROR|Invalid|Incomplete`)
)

// Specs returns the DGS-1510 functions.
func Specs() []*action.Spec {
	return []*action.Spec{
		switches.TimeSpec(switches.DGS1510, setTime),
		switches.ClockSpec(switches.DGS1510, func(ctx context.Context, req *action.Request) error {
			return switches.ConsoleClock(ctx, req, showClock, func(ctx context.Context) (string, error) {
				return console(ctx, req, []string{showClock, logout}, readPause)
			})
		}),
		switches.InterfacesSpec(switches.DGS1510, interfaces),
		switches.UptimeSpec(switches.DGS1510, uptime),
		switches.SNMPSpec(switches.DGS1510, snmp),
		switches.PortsSpec(switches.DGS1510, ports),
		switches.BackupSpec(switches.DGS1510, backup),
		switches.RestoreSpec(switches.DGS1510, restore),
		switches.RebootSpec(switches.DGS1510, reboot),
	}
}

// setTime leaves this host as the only SNTP server, with Central European time and its summer time, sets the
// name when given and saves, all through the telnet console. The Synced state may take a poll to show.
func setTime(ctx context.Context, req *action.Request) error {
	name := req.Args.String("name")
	if name != "" && !consoleWord.MatchString(name) {
		return fmt.Errorf("%w: the name goes into a console command: printable characters without spaces",
			action.ErrArguments)
	}

	server, err := req.Server(ctx)
	if err != nil {
		return err
	}

	current, err := console(ctx, req, []string{"show sntp", logout}, readPause)
	if err != nil && current == "" {
		return err
	}

	output, err := console(ctx, req, Commands(SNTPServers(current), server, name), configPause)

	show(req, output, shownLines)

	return saved(output, err)
}

// SNTPServers returns the servers show sntp lists: the lines that start with an IPv4 address.
func SNTPServers(transcript string) []string {
	var servers []string

	for line := range strings.Lines(transcript) {
		fields := strings.Fields(line)
		if len(fields) > 0 && address.MatchString(fields[0]) {
			servers = append(servers, fields[0])
		}
	}

	return servers
}

// Commands are the console commands that leave server as the only SNTP server, set the zone, summer time and
// name, save and show the result.
func Commands(current []string, server, name string) []string {
	commands := []string{configure}

	for _, other := range current {
		if other != server {
			commands = append(commands, "no sntp server "+other)
		}
	}

	if !slices.Contains(current, server) {
		commands = append(commands, "sntp server "+server)
	}

	commands = append(commands, "sntp enable", "clock timezone + 1 0",
		"clock summer-time recurring last sun mar 02:00 last sun oct 03:00 60")

	if name != "" {
		commands = append(commands, "snmp-server name "+name)
	}

	return append(commands, "end", saveCommand, "y", "", "",
		"show sntp", showClock, logout)
}

// console sends commands with pause after each and returns the transcript without terminal control codes.
func console(ctx context.Context, req *action.Request, commands []string, pause time.Duration) (string, error) {
	password, err := req.Password()
	if err != nil {
		return "", err
	}

	transcript, err := telnet.Session(ctx, req.Address(), &telnet.SessionOptions{
		User: req.User(), Password: password, EOL: switches.EOL(req), Commands: commands,
		LoginWait: loginWait, Pause: pause,
		Timeout: sessionMargin + time.Duration(len(commands))*pause,
	})

	return terminalControl.ReplaceAllString(transcript, ""), err
}
