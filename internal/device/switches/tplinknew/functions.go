package tplinknew

import (
	"context"
	_ "embed"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/switches"
	"github.com/inode64/netbrida/internal/device/uniform"
)

// answerWidth cuts each line of an answer, as the script did.
const answerWidth = 600

var (
	//go:embed time.dialog
	timeDialog string
	//go:embed firmware.dialog
	firmwareDialog string
)

// tftpName is what may go in the firmware command: a path under the TFTP root, nothing that could end the
// console line or add a dialog field.
var tftpName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9._/-]*$`)

// Specs returns the functions of the newer TP-Link switches.
func Specs() []*action.Spec {
	family := switches.TPLinkNew

	return []*action.Spec{
		switches.InterfacesSpec(family, func(ctx context.Context, req *action.Request) error {
			return NewCLI(req).Interfaces(ctx)
		}),
		switches.UptimeSpec(family, func(ctx context.Context, req *action.Request) error {
			return NewCLI(req).Uptime(ctx)
		}),
		switches.ClockSpec(family, func(ctx context.Context, req *action.Request) error {
			return NewCLI(req).Clock(ctx)
		}),
		switches.SNMPSpec(family, func(ctx context.Context, req *action.Request) error {
			return NewCLI(req).SNMP(ctx)
		}),
		switches.PortsSpec(family, func(ctx context.Context, req *action.Request) error {
			return NewCLI(req).Ports(ctx)
		}),
		switches.CommunitySpec(family, func(ctx context.Context, req *action.Request) error {
			return NewCLI(req).Community(ctx)
		}),
		switches.BackupSpec(family, backup),
		switches.RestoreSpec(family, restore),
		switches.RebootSpec(family, reboot),
		switches.TimeSpec(family, setTime),
		poeCycleSpec(),
		switches.PortStateSpec(family, func(ctx context.Context, req *action.Request) error {
			return NewCLI(req).PortState(ctx)
		}),
		{
			Run: sendJSON, Kind: config.KindSwitch, Name: "json", Families: []string{family},
			Change: nil, Level: config.LevelAdmin,
			Summary: "Log in to the JSON web and send each body to its path as the web does, showing the " +
				"answers with the session token hidden. {\"operation\":\"load\"} reads a store, as in " +
				"/data/systemTimeConfig.json {\"operation\":\"load\"}, and {\"operation\":\"read\"} a model, " +
				"which answers its defaults to load; other operations change the switch.",
			Params: []action.Param{{
				Name: "requests", Description: "One PATH BODY line per request: the path and the JSON body.",
				Type: action.Lines, Required: true,
			}},
		},
		{
			Run: firmware, Kind: config.KindSwitch, Name: "firmware-tftp", Families: []string{family},
			Change: nil, Level: config.LevelAdmin,
			Summary: "Upgrade the firmware from the console: the switch fetches image by TFTP from the address " +
				"it reaches this host by, which must serve it; the dialog confirms the upgrade and the reboot.",
			Params: []action.Param{
				{
					Name:        switches.ParamImage,
					Description: "Image path relative to the root of the TFTP server on this host.",
					Type:        action.String,
					Required:    true,
				},
			},
		},
	}
}

// setTime plays the console dialog: NTP from this host, UTC+01:00 with the predefined European summer
// time, then saves. The console of these switches is used because not every model has the time in the
// web (the T2600G v4 has no telnet: there the json function writes /data/systemTimeConfig.json).
func setTime(ctx context.Context, req *action.Request) error {
	if req.Args.String(switches.ParamName) != "" {
		return fmt.Errorf("%w: on %s the time dialog does not set the name; use the console function",
			action.ErrArguments, req.Family)
	}

	return play(ctx, req, timeDialog, nil)
}

// firmware plays the TFTP upgrade dialog.
func firmware(ctx context.Context, req *action.Request) error {
	image := req.Args.String(switches.ParamImage)
	if !tftpName.MatchString(image) || strings.Contains(image, "..") {
		return fmt.Errorf("%w: image must be a plain path under the TFTP root", action.ErrArguments)
	}

	return play(ctx, req, firmwareDialog, map[string]string{"IMAGE": image})
}

// play plays a dialog, which goes on to its end when the console refuses one of its commands.
func play(ctx context.Context, req *action.Request, dialog string, variables map[string]string) error {
	transcript, err := switches.PlayDialog(ctx, req, dialog, variables)
	if err != nil {
		return err
	}

	return refusal(transcript)
}

type request struct {
	path string
	body []byte
}

// sendJSON posts each body to its path in one session.
func sendJSON(ctx context.Context, req *action.Request) error {
	lines := req.Args.Lines("requests")
	requests := make([]request, 0, len(lines))

	for _, line := range lines {
		path, body, found := strings.Cut(strings.TrimSpace(line), " ")
		body = strings.TrimSpace(body)

		if !found || !strings.HasPrefix(path, "/") || !json.Valid([]byte(body)) {
			return fmt.Errorf("%w: %q is not PATH JSON-BODY", action.ErrArguments, line)
		}

		requests = append(requests, request{path: path, body: []byte(body)})
	}

	return with(ctx, req, func(session *Session) error {
		for _, item := range requests {
			req.Printf("== %s %s", item.path, item.body)

			response, err := session.Post(ctx, item.path, item.body)
			if err != nil {
				return err
			}

			for line := range strings.SplitSeq(strings.ReplaceAll(response.Text(), "\r", ""), "\n") {
				uniform.PrintCut(req, line, answerWidth)
			}
		}

		return nil
	})
}
