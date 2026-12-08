package fss3900

import (
	"context"
	"fmt"
	"strconv"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/device/switches"
	"github.com/inode64/netbrida/internal/transport/web"
)

const portConfigPage = "/intfconfig.asp"

func portState(ctx context.Context, req *action.Request) error {
	return with(ctx, req, func(session *Session) error {
		var table map[string][]string

		name := req.Args.String(switches.ParamPort)

		return switches.ControlPort(ctx, req, func(ctx context.Context) (bool, error) {
			page, err := session.web.Get(ctx, portConfigPage)
			if err != nil {
				return false, err
			}

			table = columns(page.Text())

			states := map[string]string{}
			for index, port := range table["intfname"] {
				states[port] = cell(table, "intfenable", index)
			}

			return switches.PortEnabled(states, name, "up", "down")
		}, func(ctx context.Context, enabled bool) error {
			form, err := portStateForm(table, name, enabled)
			if err != nil {
				return err
			}

			response, err := session.web.Post(
				ctx,
				"/goform/IntfConfig",
				form,
				web.Referer(session.web.URL(portConfigPage)),
			)
			if err != nil {
				return err
			}

			return outcome(response)
		})
	})
}

// The page disables every unchanged control before submitting; only the selected status is sent.
func portStateForm(table map[string][]string, name string, enabled bool) (web.Form, error) {
	form := web.Values("portnum", strconv.Itoa(len(table["intfname"])))

	state := "down"
	if enabled {
		state = "up"
	}

	for index, port := range table["intfname"] {
		number := strconv.Itoa(index + 1)

		id := cell(table, "deviceid", index)
		if id == "" {
			return nil, fmt.Errorf("%w: no deviceid for port %s", switches.ErrUnexpected, port)
		}

		form.Add("deviceid"+number, id)

		if port == name {
			form.Add("status"+number, state)
		}
	}

	return form, nil
}
