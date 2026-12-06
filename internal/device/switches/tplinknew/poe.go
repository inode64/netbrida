package tplinknew

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/switches"
	"github.com/inode64/netbrida/internal/sleep"
)

const (
	paramPort      = "port"
	paramOff       = "off"
	poeOffDefault  = 5
	poeOffMost     = 60
	commandPoEOff  = "power inline supply disable"
	commandPoEOn   = "power inline supply enable"
	poeEnabledWord = "enable"
	// restoreTimeout bounds turning the power back on after the run was cancelled.
	restoreTimeout = 30 * time.Second
)

func poeCycleSpec() *action.Spec {
	return &action.Spec{
		Run: func(ctx context.Context, req *action.Request) error {
			return NewCLI(req).PoECycle(ctx)
		},
		Kind: config.KindSwitch, Name: "poe-cycle", Families: []string{switches.TPLinkNew}, Change: nil,
		Level: config.LevelWrite,
		Summary: "Power a port's PoE off and back on from the console, to restart the device it feeds, such as " +
			"a camera or an access point. Refuses a port whose PoE is not enabled, so it never turns on power " +
			"that was off; if a step fails once the power is off, it turns it back on. The configuration is " +
			"not saved: the startup configuration stays as it was.",
		Params: []action.Param{
			{
				Name: paramPort, Type: action.String, Required: true,
				Description: "Port as interfaces names it, such as Gi1/0/5.",
			},
			{
				Name: paramOff, Type: action.Integer, Required: false,
				Description: "Seconds without power (default 5, at most 60).",
			},
		},
	}
}

// PoECycle turns the PoE of a port off and on, without saving.
func (c *CLI) PoECycle(ctx context.Context) error {
	name, port, off, err := c.cycleArgs()
	if err != nil {
		return err
	}

	return action.Keep(ctx, c.req, consoleSession, c.open, func(session *session) error {
		output, err := session.run(ctx, "show power inline configuration "+port, promptTimeout)
		if err != nil {
			return err
		}

		err = poeEnabled(output, name)
		if err != nil {
			return err
		}

		err = c.cycle(ctx, session, port, name, off)
		if err != nil {
			return err
		}

		output, err = session.run(ctx, "show power inline information "+port, promptTimeout)
		if err != nil {
			return err
		}

		for line := range strings.Lines(strings.ReplaceAll(output, "\r", "")) {
			if strings.TrimSpace(line) != "" {
				c.req.Printf("%s", strings.TrimRight(line, " \n"))
			}
		}

		return nil
	})
}

// cycleArgs reads the port, as given and as the interface command names it, and the time without power.
func (c *CLI) cycleArgs() (string, string, time.Duration, error) {
	name := c.req.Args.String(paramPort)

	match := portName.FindStringSubmatch(name)
	if match == nil {
		return "", "", 0, fmt.Errorf("%w: port %q is not one interfaces lists, such as Gi1/0/5",
			action.ErrArguments, name)
	}

	seconds := poeOffDefault
	if c.req.Args.Has(paramOff) {
		seconds = c.req.Args.Int(paramOff)
		if seconds < 1 || seconds > poeOffMost {
			return "", "", 0, fmt.Errorf("%w: off must be from 1 to %d seconds", action.ErrArguments, poeOffMost)
		}
	}

	return name, "interface " + interfaceType(match[1]) + " " + match[2], time.Duration(seconds) * time.Second, nil
}

// cycle runs the change; once the command that turns the power off was sent, a failed or cancelled step still
// turns it back on. Only a refusal of that command by the console leaves the power as it was.
func (c *CLI) cycle(ctx context.Context, session *session, port, name string, off time.Duration) error {
	for _, command := range []string{commandConfigure, port} {
		_, err := session.run(ctx, command, promptTimeout)
		if err != nil {
			return err
		}
	}

	_, err := session.run(ctx, commandPoEOff, promptTimeout)
	if errors.Is(err, switches.ErrUnexpected) {
		return err
	}

	if err == nil {
		c.req.Printf("%s: %s: PoE off for %s", c.req.Name, name, off)

		err = sleep.For(ctx, off)
	}

	if err != nil {
		// The run was cancelled or the answer lost, but the device must not stay without power.
		var cancel context.CancelFunc

		ctx, cancel = context.WithTimeout(context.WithoutCancel(ctx), restoreTimeout)
		defer cancel()
	}

	_, onErr := session.run(ctx, commandPoEOn, promptTimeout)
	if onErr != nil {
		return fmt.Errorf("%w: %s may be left without PoE: %w", switches.ErrUnexpected, name, onErr)
	}

	c.req.Printf("%s: %s: PoE on again (not saved)", c.req.Name, name)

	_, endErr := session.run(ctx, commandEnd, promptTimeout)

	if err != nil {
		return err
	}

	return endErr
}

// poeEnabled checks the row of name in show power inline configuration: its PoE status must read Enable.
// A row it cannot read refuses too, as cycling might turn on power that was off.
func poeEnabled(output, name string) error {
	for line := range strings.Lines(strings.ReplaceAll(output, "\r", "")) {
		fields := strings.Fields(line)
		if len(fields) < 2 || !strings.EqualFold(fields[0], name) {
			continue
		}

		for _, field := range fields[1:] {
			switch strings.ToLower(strings.TrimSuffix(field, "d")) {
			case poeEnabledWord:
				return nil
			case "disable":
				return fmt.Errorf("%w: PoE is disabled on %s; nothing changed", action.ErrArguments, name)
			}
		}
	}

	return fmt.Errorf("%w: cannot tell from the console whether PoE is enabled on %s; nothing changed: %s",
		switches.ErrUnexpected, name, tail(output))
}
