package dgs1510

import (
	"context"
	"fmt"
	"strings"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/device/switches"
)

func portState(ctx context.Context, req *action.Request) error {
	name := req.Args.String(switches.ParamPort)
	if !ethernetPort.MatchString(name) {
		return fmt.Errorf("%w: use the exact ethN/N/N name from interfaces", action.ErrArguments)
	}

	return switches.ControlPort(ctx, req, func(ctx context.Context) (bool, error) {
		return readPortState(ctx, req, name)
	}, func(ctx context.Context, enabled bool) error {
		command := "shutdown"
		if enabled {
			command = "no shutdown"
		}

		output, err := switches.Transcript(ctx, req, []string{
			configure, "interface ethernet " + strings.TrimPrefix(name, "eth"),
			command, "end", logout,
		}, "", configPause)
		if failedLines.MatchString(switches.Answers(output)) {
			return fmt.Errorf("%w: console refused the port change", switches.ErrUnexpected)
		}
		// A new connection reads back the result, even if logout closed the transport.
		if err != nil && !strings.Contains(output, logout) {
			return err
		}

		return nil
	})
}

func readPortState(ctx context.Context, req *action.Request, name string) (bool, error) {
	output, err := switches.Transcript(ctx, req, []string{pagingOff, "show interfaces description", logout}, "",
		readPause)

	return enabled(output, err, name)
}

// enabled is the administrative state of port name in the listing of a session that ended with err.
func enabled(output string, err error, name string) (bool, error) {
	if err != nil {
		return false, err
	}

	states := map[string]string{}

	for line := range strings.Lines(output) {
		fields := strings.Fields(line)
		if len(fields) >= 3 && ethernetPort.MatchString(fields[0]) {
			states[fields[0]] = fields[2]
		}
	}

	return switches.PortEnabled(states, name, "enabled", disabledAdmin)
}
