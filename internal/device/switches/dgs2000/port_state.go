package dgs2000

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/device/switches"
)

const logoutCommand = "logout"

func portState(ctx context.Context, req *action.Request) error {
	name := req.Args.String(switches.ParamPort)

	match := portArgument.FindStringSubmatch(name)
	if match == nil {
		return fmt.Errorf("%w: use the exact port name from interfaces", action.ErrArguments)
	}

	return with(ctx, req, func(session *Session) error {
		return switches.ControlPort(ctx, req, func(ctx context.Context) (bool, error) {
			answer, err := session.Read(ctx, "portCtrlEntry")
			if err != nil {
				return false, err
			}

			return portAdmin(answer, name)
		}, func(ctx context.Context, enabled bool) error {
			state, medium := "disable", ""
			if enabled {
				state = "enable"
			}

			if strings.EqualFold(match[2], "F") {
				medium = " medium_type fiber"
			}

			return change(ctx, req, []string{"config ports " + match[1] + medium + " state " + state, logoutCommand})
		})
	})
}

func portAdmin(answer, name string) (bool, error) {
	var reply struct {
		Result []map[string]value `json:"result"`
	}

	err := json.Unmarshal([]byte(answer), &reply)
	if err != nil {
		return false, fmt.Errorf("%w: cannot read portCtrlEntry: %w", switches.ErrUnexpected, err)
	}

	media := map[value]int{}
	for _, row := range reply.Result {
		media[row["portCtrlIndex"]]++
	}

	states := map[string]string{}

	for _, row := range reply.Result {
		index := row["portCtrlIndex"]
		state := string(row["portCtrlAdminState"])
		// Speed Disabled is a separate setting that a state-only command cannot safely undo.
		if row["portCtrlSpeed"] == portDisabled {
			state = "speed-disabled; change speed in the switch first"
		}

		states[portName(string(index), string(row["portCtrlMediumType"]), media[index] > 1)] = state
	}

	return switches.PortEnabled(states, name, enabled, disabled)
}
