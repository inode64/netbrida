package sharp

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/transport/web"
)

// The remote operation settings are part of the form of the operation settings, which posts to its own page.
const (
	operationPage = "/common_operation_basic.html"
	operationForm = "sys_operation"
	// remoteField is the authority of remote software operation, from VNC software on any PC; specificField from
	// the PC that hostField names, and serviceField by a user with a password, which the service enables.
	remoteField   = "ggt_select(74)"
	specificField = "ggt_select(76)"
	hostField     = "ggt_textbox(77)"
	serviceField  = "ggt_select(79)"
	allowed       = "1"
	forbidden     = "2"
	// ordinateField takes the scroll position of the page, which the browser sends with the form.
	ordinateField = "ordinate"
)

// remoteFields are the authorities of remote operation, with the words the output gives them.
func remoteFields() [][2]string {
	return [][2]string{{remoteField, "any PC"}, {specificField, "specific PC"}, {serviceField, "user with password"}}
}

func remoteSpec(families []string) *action.Spec {
	return &action.Spec{
		Run: remotePanel, Kind: config.KindPrinter, Name: "remote-panel", Families: families,
		Level: config.LevelRead, Change: uniform.ChangeUnlessShow(config.LevelAdmin),
		Summary: "Show, enable or disable the remote operation of the touch panel of a Sharp by VNC, through its " +
			"web, only for a printer whose entry has a password of its own: the operational authority of remote " +
			"software operation, from a VNC client on any PC, and of the operation from a specific PC and by a " +
			"user with password, as the printer words them. enable allows remote software operation; disable " +
			"forbids all three. Sharp's manual says someone at the printer accepts each connection on its panel. " +
			"It sends the form of the operation settings as the browser does, reads it again to check the " +
			"change and shows the resulting state; a state already set changes nothing.",
		Params: []action.Param{{
			Name: uniform.ParamState, Type: action.String, Required: false,
			Description: "show (default), enable or disable.",
		}},
	}
}

func remotePanel(ctx context.Context, req *action.Request) error {
	state, err := uniform.State(req)
	if err != nil {
		return err
	}

	return withSession(ctx, req, func(login *session) error {
		controls, err := login.operationControls(ctx)
		if err != nil {
			return err
		}

		wanted := remoteChange(controls, state)
		if len(wanted) == 0 {
			printRemote(req, controls, "")

			return nil
		}

		for name, value := range wanted {
			setValue(controls, name, value)
		}

		setValue(controls, actionField, submitButton)
		setValue(controls, ordinateField, "0")

		response, err := login.web.Post(ctx, operationPage, submission(controls),
			web.Referer(login.web.URL(operationPage)))
		if err != nil {
			return err
		}

		if !response.Success() {
			return fmt.Errorf("%w: the operation settings answered %d", errUnexpected, response.Status)
		}

		return login.reportRemote(ctx, req, state, wanted, response.Text())
	})
}

// operationControls reads the form of the operation settings and checks that its remote operation fields are
// the ones this package knows, since the web numbers its fields and another model could number them otherwise.
func (s *session) operationControls(ctx context.Context) ([]formControl, error) {
	page, err := s.page(ctx, operationPage)
	if err != nil {
		return nil, err
	}

	controls, err := formControls(page, operationForm)
	if err != nil {
		return nil, err
	}

	for _, field := range remoteFields() {
		found, held := findControl(controls, field[0])
		if !held || found.kind != kindSelect || found.disabled || len(found.options) != 2 ||
			found.options[0][0] != allowed || found.options[1][0] != forbidden {
			return nil, fmt.Errorf("%w: the operation settings have no remote operation list %s", errUnexpected,
				field[0])
		}
	}

	if found, held := findControl(controls, hostField); !held || found.kind != fieldText {
		return nil, fmt.Errorf("%w: the operation settings have no %s field %s", errUnexpected, fieldText, hostField)
	}

	return controls, nil
}

// remoteChange is what state changes in controls: nothing when they already hold it.
func remoteChange(controls []formControl, state string) map[string]string {
	wanted := map[string]string{}

	for _, field := range remoteFields() {
		current, _ := findControl(controls, field[0])

		switch {
		case state == uniform.StateEnable && field[0] == remoteField && current.value != allowed:
			wanted[field[0]] = allowed
		case state == uniform.StateDisable && current.value != forbidden:
			wanted[field[0]] = forbidden
		}
	}

	return wanted
}

// reportRemote reads the operation settings again, checks that they hold wanted and prints them. answer is the
// page the printer showed after the change, whose message tells why it refused one.
func (s *session) reportRemote(ctx context.Context, req *action.Request, state string, wanted map[string]string,
	answer string,
) error {
	controls, err := s.operationControls(ctx)
	if err != nil {
		return err
	}

	for _, name := range slices.Sorted(maps.Keys(wanted)) {
		held, _ := findControl(controls, name)
		if held.value == wanted[name] {
			continue
		}

		reason := cmp.Or(message(answer), fmt.Sprintf("%s holds %q, not %q", name, held.value, wanted[name]))

		return fmt.Errorf("%w: %s did not %s the remote operation: %s", errRefused, s.req.Name, state, reason)
	}

	printRemote(req, controls, state+"d")

	return nil
}

// printRemote writes each authority of remote operation with the words of the printer, and the PC of the
// specific one when it has one; done says what the run changed, if anything.
func printRemote(req *action.Request, controls []formControl, done string) {
	heading := req.Name + ": remote operation of the panel by VNC"
	if done != "" {
		heading += " " + done
	}

	req.Printf("%s", heading)

	width := 0
	for _, field := range remoteFields() {
		width = max(width, len(field[1]))
	}

	for _, field := range remoteFields() {
		current, _ := findControl(controls, field[0])
		shown := current.value

		for _, choice := range current.options {
			if choice[0] == current.value {
				shown = choice[1]
			}
		}

		if host, _ := findControl(controls, hostField); field[0] == specificField && host.value != "" {
			shown += ", " + host.value
		}

		req.Printf("  %s%s  %s", field[1], pad(field[1], width), shown)
	}
}
