// Package apcnmc manages the network management cards of APC UPSs (NMC2 and NMC3) through their console,
// by telnet or SSH, and their file system, by FTP or SCP. None of it cuts the output of the UPS.
package apcnmc

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/ups"
	"github.com/inode64/netbrida/internal/transport/sshclient"
	"github.com/inode64/netbrida/internal/transport/telnet"
)

const (
	paramVia       = "via"
	viaTelnet      = "telnet"
	viaSSH         = "ssh"
	defaultPause   = 2 * time.Second
	loginWait      = 4 * time.Second
	consoleTimeout = 120 * time.Second
)

// terminalControl matches the escape sequences consoles send to clear and move around the screen.
var terminalControl = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]`)

// Specs returns the APC network management card functions.
func Specs() []*action.Spec {
	return append([]*action.Spec{
		{
			Run:      consoleRun,
			Kind:     config.KindUPS,
			Name:     "console",
			Families: families(),
			Change:   nil,
			Level:    config.LevelAdmin,
			Summary: "Log in to the card console by telnet or SSH and send each command with a pause; shows " +
				"the transcript with the password hidden.",
			Params: []action.Param{
				{Name: "commands", Description: "Commands, one per line.", Type: action.Lines, Required: true},
				viaConsole(),
				{
					Name: "pause", Description: "Seconds after each command (default 2).",
					Type: action.Integer, Required: false,
				},
				{
					Name: "timeout", Description: "Seconds for the whole session (default 120).",
					Type: action.Integer, Required: false,
				},
			},
		},
		{
			Run: info, Kind: config.KindUPS, Name: "info", Families: families(), Change: nil, Level: config.LevelRead,
			Summary: "Show the system page of the card console: name, contact, location, uptime and the " +
				"versions of its Bootmon, AOS and application modules.",
			Params: []action.Param{viaConsole()},
		},
		filesSpec(),
		downloadSpec(),
		uploadSpec(),
		firmwareSpec(),
	}, slices.Concat(uniformSpecs(), statusSpecs())...)
}

func families() []string { return []string{ups.APCNMC} }

func viaConsole() action.Param {
	return action.Param{Name: paramVia, Description: "telnet (default) or ssh.", Type: action.String, Required: false}
}

func consoleRun(ctx context.Context, req *action.Request) error {
	transcript, err := session(ctx, req, req.Args.Lines("commands"),
		seconds(req.Args.Int("pause"), defaultPause), seconds(req.Args.Int("timeout"), consoleTimeout))

	_, writeErr := req.Write([]byte(transcript))

	if err != nil {
		return err
	}

	return writeErr
}

func info(ctx context.Context, req *action.Request) error {
	transcript, err := session(ctx, req, []string{commandSystem, commandExit}, defaultPause, consoleTimeout)

	_, writeErr := req.Write([]byte(transcript))

	if err != nil {
		return err
	}

	return writeErr
}

// session runs commands on the console selected by the via argument and returns the transcript without
// terminal control sequences.
func session(ctx context.Context, req *action.Request, commands []string, pause, timeout time.Duration) (
	string, error,
) {
	password, err := req.Password()
	if err != nil {
		return "", err
	}

	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var transcript string

	switch via := req.Args.String(paramVia); via {
	case "", viaTelnet:
		// The telnet console wants CR alone: with CR LF, the LF becomes part of the next field, such as a
		// four-character password "apc\n".
		transcript, err = telnet.Session(ctx, req.Address(), &telnet.SessionOptions{
			User: req.User(), Password: password, EOL: telnet.EOL(req.Device.Telnet.EOL, "\r"),
			Commands: commands, LoginWait: loginWait, Pause: pause, Timeout: timeout,
		})
	case viaSSH:
		transcript, err = shell(ctx, req, password, commands, pause)
	default:
		return "", fmt.Errorf("%w: via must be telnet or ssh, not %q", action.ErrArguments, via)
	}

	return terminalControl.ReplaceAllString(transcript, ""), err
}

func shell(ctx context.Context, req *action.Request, password string, commands []string, pause time.Duration) (
	string, error,
) {
	client, err := sshclient.Dial(ctx, req.Address(), sshOptions(req, password))
	if err != nil {
		return "", err
	}

	transcript, err := client.Shell(ctx, commands, loginWait, pause)

	closeErr := client.Close()
	if err == nil {
		err = closeErr
	}

	return transcript, err
}

// sshOptions are the credentials of the card and the algorithm overrides of its configuration.
func sshOptions(req *action.Request, password string) *sshclient.Options {
	return &sshclient.Options{
		User: req.User(), Password: password, HostKeyAlgorithms: req.Device.SSH.HostKeyAlgorithms,
		KeyExchanges: req.Device.SSH.KeyExchanges, Ciphers: req.Device.SSH.Ciphers,
	}
}

func seconds(value int, fallback time.Duration) time.Duration {
	if value <= 0 {
		return fallback
	}

	return time.Duration(value) * time.Second
}

func pause(ctx context.Context, wait time.Duration) error {
	timer := time.NewTimer(wait)
	defer timer.Stop()

	select {
	case <-timer.C:
		return nil
	case <-ctx.Done():
		return fmt.Errorf("pause: %w", ctx.Err())
	}
}

// moduleVersion matches the module lines of the system page, such as "Bootmon: bootmon:v1.0.9".
var moduleVersion = regexp.MustCompile(`(?m)^\s*(Bootmon|AOS|App):\s+(\S+)`)

// versions reads the module versions from the system page.
func versions(ctx context.Context, req *action.Request) (map[string]string, error) {
	transcript, err := session(ctx, req, []string{commandSystem, commandExit}, defaultPause, consoleTimeout)
	if err != nil {
		return nil, err
	}

	found := map[string]string{}
	for _, match := range moduleVersion.FindAllStringSubmatch(transcript, -1) {
		found[match[1]] = match[2]
	}

	if len(found) == 0 {
		return nil, fmt.Errorf("%w: no module versions on the system page: %s", errUnexpected,
			strings.TrimSpace(lastLines(transcript, 5))) //nolint:mnd // Enough to see where the console stopped.
	}

	return found, nil
}

func lastLines(text string, count int) string {
	lines := strings.Split(strings.TrimSpace(text), "\n")

	return strings.Join(lines[max(len(lines)-count, 0):], "\n")
}
