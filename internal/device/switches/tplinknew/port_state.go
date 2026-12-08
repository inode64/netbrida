package tplinknew

import (
	"context"
	"fmt"
	"strings"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/device/switches"
)

// PortState changes the administrative state through the same console used by Interfaces.
func (c *CLI) PortState(ctx context.Context) error {
	name := c.req.Args.String(switches.ParamPort)

	match := portName.FindStringSubmatch(name)
	if match == nil {
		return fmt.Errorf("%w: port must be named as in interfaces", action.ErrArguments)
	}

	return action.Keep(ctx, c.req, consoleSession, c.open, func(session *session) error {
		return switches.ControlPort(ctx, c.req, func(ctx context.Context) (bool, error) {
			return session.portEnabled(ctx, name)
		}, func(ctx context.Context, enabled bool) error {
			command := "shutdown"
			if enabled {
				command = "no shutdown"
			}

			for _, cmd := range []string{
				commandConfigure, "interface " + interfaceType(match[1]) + " " + match[2],
				command, commandEnd,
			} {
				_, err := session.run(ctx, cmd, promptTimeout)
				if err != nil {
					return err
				}
			}

			return nil
		})
	})
}

func (s *session) portEnabled(ctx context.Context, name string) (bool, error) {
	output, err := s.run(ctx, "show interface configuration", promptTimeout)
	if err != nil {
		return false, err
	}

	states := map[string]string{}
	for _, row := range table(output) {
		states[row[columnPort]] = strings.ToLower(row[columnState])
	}

	return switches.PortEnabled(states, name, "enable", "disable")
}
