package switches

import (
	"context"
	"fmt"
	"maps"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/transport/sshclient"
	"github.com/inode64/netbrida/internal/transport/telnet"
)

const (
	defaultPause   = 2 * time.Second
	loginWait      = 3 * time.Second
	consoleTimeout = 180 * time.Second
	dialogMaxSize  = 64 << 10
	viaTelnet      = "telnet"
	viaSSH         = "ssh"
)

// hiddenArgument hides what follows password, secret or passwd in a console transcript, such as the
// passwords of a configuration listing.
var hiddenArgument = regexp.MustCompile(`(?i)((?:password|secret|passwd)\s+(?:\d\s+)?)\S+`)

// terminalControl matches the escape sequences consoles send to clear and move around the screen.
var terminalControl = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]`)

func consoleSpec() *action.Spec {
	return &action.Spec{
		Run: console, Kind: config.KindSwitch, Name: "console", Families: nil, Change: nil, Level: config.LevelAdmin,
		Summary: "Log in to the console by telnet or SSH and send each command with a pause; shows the " +
			"transcript with passwords hidden. A command @PASSWORD@ sends the password, for consoles that " +
			"ask for it again. Some consoles end without an exit status: judge the result by the transcript.",
		Params: []action.Param{
			{Name: "commands", Description: "Commands, one per line.", Type: action.Lines, Required: true},
			{Name: "via", Description: "telnet (default) or ssh.", Type: action.String, Required: false},
			{
				Name:        "pause",
				Description: "Seconds after each command (default 2).",
				Type:        action.Integer,
				Required:    false,
			},
			{
				Name: "timeout", Description: "Seconds for the whole session (default 180).",
				Type: action.Integer, Required: false,
			},
		},
	}
}

func console(ctx context.Context, req *action.Request) error {
	transcript, err := run(ctx, req, req.Args.Lines("commands"), req.Args.String("via"),
		seconds(req.Args.Int("pause"), defaultPause), seconds(req.Args.Int("timeout"), consoleTimeout))

	_, writeErr := req.Write([]byte(hiddenArgument.ReplaceAllString(transcript, "$1<HIDDEN>")))

	if err != nil {
		return err
	}

	return writeErr
}

// Transcript runs commands on the console, by telnet unless via is ssh, with pause after each, and returns
// the transcript without terminal control sequences, for a family to read. Output written through req
// stays masked; a transcript shown otherwise must be masked by the caller.
func Transcript(ctx context.Context, req *action.Request, commands []string, via string, pause time.Duration) (
	string, error,
) {
	return run(ctx, req, commands, via, pause, consoleTimeout)
}

func run(ctx context.Context, req *action.Request, commands []string, via string, pause, timeout time.Duration) (
	string, error,
) {
	password, err := req.Password()
	if err != nil {
		return "", err
	}

	ctx, cancel := context.WithTimeout(ctx, timeout)

	defer cancel()

	var transcript string

	switch via {
	case "", viaTelnet:
		transcript, err = telnet.Session(ctx, req.Address(), &telnet.SessionOptions{
			User: req.User(), Password: password, EOL: EOL(req), Commands: commands,
			LoginWait: loginWait, Pause: pause, Timeout: timeout,
		})
	case viaSSH:
		transcript, err = shell(ctx, req, password, commands, pause)
	default:
		return "", fmt.Errorf("%w: via must be telnet or ssh, not %q", action.ErrArguments, via)
	}

	return terminalControl.ReplaceAllString(transcript, ""), err
}

func shell(ctx context.Context, req *action.Request, password string, commands []string, pause time.Duration) (
	string, error,
) {
	client, err := sshclient.Dial(ctx, req.Address(), SSHOptions(req, req.User(), password))
	if err != nil {
		return "", err
	}

	transcript, err := client.Shell(ctx, commands, loginWait, pause)

	closeErr := client.Close()
	if err == nil {
		err = closeErr
	}

	return transcript, err
}

// SSHOptions are the SSH credentials and algorithm overrides of the device.
func SSHOptions(req *action.Request, user, password string) *sshclient.Options {
	return &sshclient.Options{
		User: user, Password: password, HostKeyAlgorithms: req.Device.SSH.HostKeyAlgorithms,
		KeyExchanges: req.Device.SSH.KeyExchanges, Ciphers: req.Device.SSH.Ciphers,
	}
}

// EOL is the telnet line ending of the device: its configuration, else its family's, else LF.
func EOL(req *action.Request) string {
	return telnet.EOL(req.Device.Telnet.EOL, familyEOL(req.Family))
}

func familyEOL(family string) string {
	switch family {
	case TPLinkLegacy, TPLinkNew, FSS3900, FSIES3110:
		return "\r\n"
	default:
		return "\n"
	}
}

func seconds(value int, fallback time.Duration) time.Duration {
	if value <= 0 {
		return fallback
	}

	return time.Duration(value) * time.Second
}

func dialogSpec() *action.Spec {
	return &action.Spec{
		Run: dialog, Kind: config.KindSwitch, Name: "dialog", Families: nil, Change: nil, Level: config.LevelAdmin,
		Summary: "Play a dialog file on the telnet console: one step per line, the expression to wait for, " +
			"the text to send and the seconds to wait, separated by tabs (\"-\" sends nothing, \";;\" starts " +
			"a comment). @PASSWORD@ is the device password, @USER@ its user and @SERVER@ the address the " +
			"device reaches this host by; other @NAME@ come from variables.",
		Params: []action.Param{
			{Name: "file", Description: "Dialog file on this host.", Type: action.String, Required: true},
			{Name: "variables", Description: "NAME=value lines for the dialog.", Type: action.Lines, Required: false},
		},
	}
}

func dialog(ctx context.Context, req *action.Request) error {
	path := req.Args.String("file")

	info, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("dialog: %w", err)
	}

	if info.Size() > dialogMaxSize {
		return fmt.Errorf("%w: %s is larger than %d bytes", action.ErrArguments, path, dialogMaxSize)
	}

	text, err := os.ReadFile(path) //nolint:gosec // The operator names the dialog file.
	if err != nil {
		return fmt.Errorf("dialog: %w", err)
	}

	variables := map[string]string{}

	for _, line := range req.Args.Lines("variables") {
		name, value, found := strings.Cut(line, "=")
		if !found {
			return fmt.Errorf("%w: variable %q is not NAME=value", action.ErrArguments, line)
		}

		variables[name] = value
	}

	return PlayDialog(ctx, req, string(text), variables)
}

// PlayDialog fills in the standard variables, which the caller's override, and plays text on the console.
func PlayDialog(ctx context.Context, req *action.Request, text string, variables map[string]string) error {
	password, err := req.Password()
	if err != nil {
		return err
	}

	values := map[string]string{"PASSWORD": password, "USER": req.User()}

	if strings.Contains(text, "@SERVER@") {
		values["SERVER"], err = req.Server(ctx)
		if err != nil {
			return err
		}
	}

	maps.Copy(values, variables)

	steps, err := telnet.ParseDialog(text, values)
	if err != nil {
		return err
	}

	return telnet.RunDialog(ctx, req.Address(), EOL(req), steps, req)
}
