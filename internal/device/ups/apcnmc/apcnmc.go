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
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/device/ups"
	"github.com/inode64/netbrida/internal/transport/telnet"
)

const (
	paramVia       = uniform.ParamVia
	defaultPause   = 2 * time.Second
	loginWait      = 4 * time.Second
	consoleTimeout = 120 * time.Second
)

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
			Params: uniform.ConsoleParams(defaultPause, consoleTimeout),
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
	transcript, err := session(
		ctx,
		req,
		req.Args.Lines(uniform.ParamCommands),
		uniform.Seconds(
			req.Args.Int(uniform.ParamPause),
			defaultPause,
		),
		uniform.Seconds(req.Args.Int(uniform.ParamTimeout), consoleTimeout),
	)

	writeErr := uniform.WriteTranscript(req, transcript)

	if err != nil {
		return err
	}

	return writeErr
}

func info(ctx context.Context, req *action.Request) error {
	nmc, err := consoleCard(req)
	if err != nil {
		return err
	}

	return nmc.info(ctx)
}

func (c *card) info(ctx context.Context) error {
	transcript, err := c.systemPage(ctx)

	_, writeErr := c.req.Write([]byte(transcript))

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
	// The telnet console wants CR alone: with CR LF, the LF becomes part of the next field, such as a
	// four-character password "apc\n".
	return uniform.Console(ctx, req, commands, &uniform.ConsoleOptions{
		Via: req.Args.String(paramVia), EOL: telnet.EOL(req.Device.Telnet.EOL, "\r"),
		LoginWait: loginWait, Pause: pause, Timeout: timeout,
	})
}

// moduleVersion matches the module lines of the system page, such as "Bootmon: bootmon:v1.0.9".
var moduleVersion = regexp.MustCompile(`(?m)^\s*(Bootmon|AOS|App):\s+(\S+)`)

// versions reads the module versions from the system page.
func (c *card) versions(ctx context.Context) (map[string]string, error) {
	transcript, err := c.systemPage(ctx)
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
