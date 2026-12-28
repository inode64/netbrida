package switches

import (
	"context"
	"fmt"
	"strings"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/uniform"
)

// PortState is the function that shows, enables or disables a port, and ParamPort its parameter that names
// the port.
const (
	PortState = "port-state"
	ParamPort = "port"
)

// PortStateSpec controls one physical port, with write access only for a change.
func PortStateSpec(family string, run Run) *action.Spec {
	spec := shared(PortState, "Show, enable or disable one Ethernet port administratively. "+
		"Enabling allows a link but does not guarantee one. This does not change PoE. "+
		"Checks the state before and after a change; does not save the startup configuration. "+
		"Disabling a management uplink can disconnect the switch before verification.", config.LevelRead,
		[]action.Param{
			{
				Name:        ParamPort,
				Type:        action.String,
				Required:    true,
				Description: "Exact physical port name from interfaces.",
			},
			{
				Name:        uniform.ParamState,
				Type:        action.String,
				Required:    false,
				Description: "show (default), enable or disable.",
			},
		}, family, func(ctx context.Context, req *action.Request) error {
			_, err := uniform.State(req)
			if err != nil {
				return err
			}

			if strings.TrimSpace(req.Args.String(ParamPort)) == "" {
				return fmt.Errorf("%w: port is required", action.ErrArguments)
			}

			return run(ctx, req)
		})
	spec.Change = uniform.ChangeUnlessShow(config.LevelWrite)

	return spec
}

// PortEnabled rejects an absent port or an unrecognized administrative state instead of inferring it
// from whether the cable has a link.
func PortEnabled(states map[string]string, name, enabledValue, disabledValue string) (bool, error) {
	value, found := states[name]
	if !found && len(states) == 0 {
		return false, fmt.Errorf("%w: it lists no port", ErrUnexpected)
	}

	if !found {
		return false, fmt.Errorf("%w: port %q is not one interfaces lists", action.ErrArguments, name)
	}

	switch value {
	case enabledValue:
		return true, nil
	case disabledValue:
		return false, nil
	default:
		return false, fmt.Errorf("%w: port %s has unknown administrative state %q", ErrUnexpected, name, value)
	}
}

// ControlPort skips an already satisfied request and verifies changes using a fresh administrative read.
// A failed write may have reached the switch, especially when it disables the management path.
func ControlPort(ctx context.Context, req *action.Request, read func(context.Context) (bool, error),
	write func(context.Context, bool) error,
) error {
	state, err := uniform.State(req)
	if err != nil {
		return err
	}

	before, err := read(ctx)
	if err != nil {
		return err
	}

	name := req.Args.String(ParamPort)
	if state == uniform.StateShow {
		req.Printf("%s: %s: admin=%s", req.Name, name, EnabledText(before))

		return nil
	}

	want := state == uniform.StateEnable
	if before == want {
		req.Printf("%s: %s: admin=%s (already set; unchanged)", req.Name, name, EnabledText(before))

		return nil
	}

	if ctx.Err() != nil {
		return fmt.Errorf("port change cancelled: %w", ctx.Err())
	}

	err = write(ctx, want)
	if err != nil {
		return fmt.Errorf("port %s: change may have applied; state unverified: %w", name, err)
	}

	after, err := read(ctx)
	if err != nil {
		return fmt.Errorf("port %s: change sent; state unverified: %w", name, err)
	}

	if after != want {
		return fmt.Errorf("%w: port %s is still %s after requesting %s", ErrUnexpected, name,
			EnabledText(after), EnabledText(want))
	}

	req.Printf("%s: %s: admin=%s (verified; not saved)", req.Name, name, EnabledText(after))

	return nil
}

// EnabledText is how the output tells a setting that is on or off.
func EnabledText(enabled bool) string {
	if enabled {
		return "enabled"
	}

	return "disabled"
}
