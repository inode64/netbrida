package tplinklegacy

import (
	"context"
	"fmt"
	"strconv"
	"strings"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/device/switches"
	"github.com/inode64/netbrida/internal/device/switches/tplinknew"
	"github.com/inode64/netbrida/internal/transport/web"
)

func portState(ctx context.Context, req *action.Request) error {
	return byDialect(ctx, req, func(session *Session, _ string) error {
		name := req.Args.String(switches.ParamPort)

		var selected portRow

		return switches.ControlPort(ctx, req, func(ctx context.Context) (bool, error) {
			var (
				err     error
				enabled bool
			)

			selected, enabled, err = session.portEnabled(ctx, name)

			return enabled, err
		}, func(ctx context.Context, enabled bool) error {
			if selected.inLAG {
				return fmt.Errorf(
					"%w: port %s belongs to a LAG; use the switch's group settings",
					action.ErrUnsupported,
					name,
				)
			}

			state := stateDisabled
			if enabled {
				state = "2"
			}

			form := web.Values("txt_ipaddr", "", tidField, session.tid, "state", state, "spd", selected.speed,
				"flowctrl", selected.flowControl, "chk_"+strconv.Itoa(selected.row), "1", "submit", "Apply",
				"t_port_name", selected.description)

			// The legacy page uses percent-encoded spaces in its hand-built query.
			query := strings.ReplaceAll(form.Encode(), "+", "%20")
			_, err := session.web.Get(ctx, portPage+"?"+query)

			return err
		})
	}, func(cli *tplinknew.CLI) error { return cli.PortState(ctx) })
}

func (s *Session) portEnabled(ctx context.Context, name string) (portRow, bool, error) {
	page, err := s.Get(ctx, portPage, nil)
	if err != nil {
		return portRow{}, false, err
	}

	rows, err := portRows(page)
	if err != nil {
		return portRow{}, false, err
	}

	var selected portRow

	states := map[string]string{}
	for _, row := range rows {
		states[row.label] = row.state
		if row.label == name {
			selected = row
		}
	}

	enabled, err := switches.PortEnabled(states, name, "2", stateDisabled)

	return selected, enabled, err
}
