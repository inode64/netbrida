package dgs1210

import (
	"context"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/device/switches"
	"github.com/inode64/netbrida/internal/transport/web"
)

const portSettingFields = 7

var (
	portSettingRow    = regexp.MustCompile(`\[\s*'\d+'(?:\s*,\s*'[^']*')+\s*\]`)
	portCapabilities  = regexp.MustCompile(`(?s)PORT_CAPABILITY_ADVERTISE_STATE\s*=\s*\[(.*?)\];`)
	capabilitiesShown = regexp.MustCompile(`PORT_CAPABILITY_ADVERTISE_show\s*=\s*'([01])'`)
)

func portState(ctx context.Context, req *action.Request) error {
	return with(ctx, req, func(session *Session) error {
		var (
			selected []string
			settings string
		)

		name := req.Args.String(switches.ParamPort)

		return switches.ControlPort(ctx, req, func(ctx context.Context) (bool, error) {
			var err error

			settings, err = session.data(ctx, "PortSetting.js")
			if err != nil {
				return false, err
			}

			selected, err = selectedSettings(settings, name)
			if err != nil {
				return false, err
			}

			return configuredPortEnabled(selected[2], name)
		}, func(ctx context.Context, enabled bool) error {
			form, err := portStateForm(settings, selected, enabled)
			if err != nil {
				return err
			}

			response, err := session.post(ctx, "Port_Setting.htm", "PortSetting.js", form)
			if err != nil {
				return err
			}

			if !response.Success() {
				return fmt.Errorf("%w: port change returned HTTP %d", switches.ErrUnexpected, response.Status)
			}

			return nil
		})
	})
}

func selectedSettings(settings, name string) ([]string, error) {
	block := portSettings.FindStringSubmatch(settings)
	if block == nil {
		return nil, fmt.Errorf("%w: missing Port_Setting", switches.ErrUnexpected)
	}

	for _, row := range portSettingRow.FindAllString(block[1], -1) {
		fields := quoted.FindAllStringSubmatch(row, -1)
		if len(fields) == 0 || fields[0][1] != name {
			continue
		}

		if len(fields) < portSettingFields {
			return nil, fmt.Errorf("%w: incomplete settings for port %s", switches.ErrUnexpected, name)
		}

		values := make([]string, len(fields))
		for index, field := range fields {
			values[index] = field[1]
		}

		return values, nil
	}

	return nil, fmt.Errorf("%w: port %q is not one interfaces lists", action.ErrArguments, name)
}

// This firmware represents administrative disable as speed=6. Enabling selects Auto (5), since the
// disabled setting no longer carries its previous speed. MDI, flow control and advertised modes survive.
func portStateForm(settings string, row []string, enabled bool) (web.Form, error) {
	number, err := strconv.Atoi(row[0])
	if err != nil || number < 1 {
		return nil, fmt.Errorf("%w: invalid port number", switches.ErrUnexpected)
	}

	mdi, err := strconv.Atoi(row[3])
	if err != nil || mdi < 1 || mdi > 3 || (row[4] != "0" && row[4] != "1") ||
		(row[6] != "1" && row[6] != "2") {
		return nil, fmt.Errorf("%w: cannot preserve port settings", switches.ErrUnexpected)
	}

	speed := speedDisabled
	if enabled {
		speed = "5"
	}

	port := fmt.Sprintf("%02d", number-1)
	form := web.Values("FormName", "portset", "port_f", port, "port_t", port, "speed", speed,
		"mdi", strconv.Itoa(mdi-1), "flow", row[4], "autodingrade", row[6], "post_url", "cgi_port.")

	shown := capabilitiesShown.FindStringSubmatch(settings)
	if enabled && len(shown) > 1 && shown[1] == "1" {
		err = keepCapabilities(settings, row[0], &form)
		if err != nil {
			return nil, err
		}
	}

	return form, nil
}

func keepCapabilities(settings, name string, form *web.Form) error {
	block := portCapabilities.FindStringSubmatch(settings)
	if block == nil {
		return fmt.Errorf("%w: missing advertised capabilities", switches.ErrUnexpected)
	}

	for _, row := range descriptionRow.FindAllStringSubmatch(block[1], -1) {
		if row[1] != name {
			continue
		}

		modes := strings.Fields(row[2])
		for _, mode := range modes {
			if !slices.Contains([]string{"10_half", "10_full", "100_half", "100_full", "1000_full"}, mode) {
				return fmt.Errorf("%w: unknown advertised mode %q", switches.ErrUnexpected, mode)
			}

			form.Add("chk"+mode, "on")
		}

		if len(modes) > 0 {
			return nil
		}
	}

	return fmt.Errorf("%w: no advertised capabilities for port %s", switches.ErrUnexpected, name)
}

func configuredPortEnabled(setting, name string) (bool, error) {
	speed, err := strconv.Atoi(setting)
	if err != nil || speed < 0 || speed > 6 {
		return false, fmt.Errorf("%w: unknown configured speed for port %s", switches.ErrUnexpected, name)
	}

	return setting != speedDisabled, nil
}
