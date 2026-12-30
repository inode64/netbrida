package switches

import (
	"context"
	"fmt"
	"io"
	"maps"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/secret"
	"github.com/inode64/netbrida/internal/transport/telnet"
)

const (
	defaultPause   = 2 * time.Second
	loginWait      = 3 * time.Second
	consoleTimeout = 180 * time.Second
	// sessionMargin covers the login and the close of a console session, whose commands take a pause each.
	sessionMargin = 30 * time.Second
	dialogMaxSize = 64 << 10
)

// echo is a transcript line that repeats a command: after the prompt, such as "switch(config-if)#description x", or
// after "Command: ", as a DGS-2000 repeats each one.
var echo = regexp.MustCompile(`^\s*(?:[^\s#]*#|Command: )`)

// Answers returns the lines of a transcript that do not repeat a command, so that looking for Success, Done or a
// failure in the answers of the console is not fooled by the text of a command, such as a port description.
func Answers(transcript string) string {
	var answers []string

	for line := range strings.Lines(transcript) {
		if !echo.MatchString(line) {
			answers = append(answers, line)
		}
	}

	return strings.Join(answers, "")
}

func consoleSpec() *action.Spec {
	return &action.Spec{
		Run: console, Kind: config.KindSwitch, Name: "console", Families: nil, Change: nil, Level: config.LevelAdmin,
		Summary: "Log in to the console by telnet or SSH and send each command with a pause; shows the " +
			"transcript with passwords hidden. A command @PASSWORD@ sends the password, for consoles that " +
			"ask for it again. Some consoles end without an exit status: judge the result by the transcript.",
		Params: uniform.ConsoleParams(defaultPause, consoleTimeout),
	}
}

func console(ctx context.Context, req *action.Request) error {
	transcript, err := run(
		ctx,
		req,
		req.Args.Lines(uniform.ParamCommands),
		req.Args.String(uniform.ParamVia),
		uniform.Seconds(
			req.Args.Int(uniform.ParamPause),
			defaultPause,
		),
		uniform.Seconds(req.Args.Int(uniform.ParamTimeout), consoleTimeout),
	)

	writeErr := uniform.WriteTranscript(req, secret.HideValues(transcript))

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
	return run(ctx, req, commands, via, pause, sessionLimit(len(commands), pause))
}

// sessionLimit is the limit of a session of count commands: with a fixed one, a long list of ports would be cut
// after changing them and before saving.
func sessionLimit(count int, pause time.Duration) time.Duration {
	return max(consoleTimeout, sessionMargin+time.Duration(count)*pause)
}

func run(ctx context.Context, req *action.Request, commands []string, via string, pause, timeout time.Duration) (
	string, error,
) {
	return uniform.Console(ctx, req, commands, &uniform.ConsoleOptions{
		Via: via, EOL: EOL(req), LoginWait: loginWait, Pause: pause, Timeout: timeout,
	})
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

	_, err = PlayDialog(ctx, req, string(text), variables)

	return err
}

// PlayDialog fills in the standard variables, which the caller's override, plays text on the console and shows
// what it prints. It also returns that, for the caller to look for a refusal, which ends no dialog.
func PlayDialog(ctx context.Context, req *action.Request, text string, variables map[string]string) (string, error) {
	password, err := req.Password()
	if err != nil {
		return "", err
	}

	values := map[string]string{"PASSWORD": password, "USER": req.User()}

	if strings.Contains(text, "@SERVER@") {
		values["SERVER"], err = req.Server(ctx)
		if err != nil {
			return "", err
		}
	}

	maps.Copy(values, variables)

	steps, err := telnet.ParseDialog(text, values)
	if err != nil {
		return "", err
	}

	// As in uniform.WriteTranscript: a dialog shows what the console prints.
	req.Config.Masker().Share(req.Masker)

	var transcript strings.Builder

	err = telnet.RunDialog(ctx, req.Host(), EOL(req), steps, io.MultiWriter(req, &transcript))

	return transcript.String(), err
}
