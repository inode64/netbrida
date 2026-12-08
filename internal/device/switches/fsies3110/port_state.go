package fsies3110

import (
	"context"
	"fmt"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/device/switches"
)

func portState(ctx context.Context, req *action.Request) error {
	name := req.Args.String(switches.ParamPort)
	if !portName.MatchString(name) {
		return fmt.Errorf("%w: use the exact Ethernet port name from interfaces", action.ErrArguments)
	}

	return switches.ControlPort(ctx, req, func(ctx context.Context) (bool, error) {
		output, err := console(ctx, req, "show interface * status")
		if err != nil {
			return false, err
		}

		states := map[string]string{}
		for _, row := range statusLine.FindAllStringSubmatch(output, -1) {
			states[row[1]] = row[2]
		}

		return switches.PortEnabled(states, name, "enabled", "disabled")
	}, func(ctx context.Context, enabled bool) error {
		command := "shutdown"
		if enabled {
			command = "no shutdown"
		}

		_, err := console(ctx, req, "configure terminal", "interface "+name, command, "end")

		return err
	})
}
