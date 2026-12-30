package uniform

import (
	"context"
	"fmt"
	"regexp"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/transport/sshclient"
	"github.com/inode64/netbrida/internal/transport/telnet"
)

// Ways the console function reaches a console.
const (
	ViaTelnet = "telnet"
	ViaSSH    = "ssh"
)

// terminalControl matches the escape sequences consoles send to clear and move around the screen.
var terminalControl = regexp.MustCompile(`\x1b\[[0-9;?]*[A-Za-z]`)

// ConsoleOptions are how a console is reached and paced.
type ConsoleOptions struct {
	// Via is ViaTelnet, also when empty, or ViaSSH.
	Via string
	// EOL ends each line sent by telnet.
	EOL string
	// LoginWait is how long the console takes to greet after the login, Pause the wait after each command and
	// Timeout the limit of the whole session.
	LoginWait, Pause, Timeout time.Duration
}

// ConsoleParams are the parameters of the console function, with the defaults of the device type.
func ConsoleParams(pause, timeout time.Duration) []action.Param {
	return []action.Param{
		{Name: ParamCommands, Description: "Commands, one per line.", Type: action.Lines, Required: true},
		{Name: ParamVia, Description: "telnet (default) or ssh.", Type: action.String, Required: false},
		{
			Name: ParamPause, Type: action.Integer, Required: false,
			Description: fmt.Sprintf("Seconds after each command (default %.0f).", pause.Seconds()),
		},
		{
			Name: ParamTimeout, Type: action.Integer, Required: false,
			Description: fmt.Sprintf("Seconds for the whole session (default %.0f).", timeout.Seconds()),
		},
	}
}

// Console logs in to the console of the device with its credentials, sends commands with a pause after each
// and returns the transcript without terminal control sequences.
func Console(ctx context.Context, req *action.Request, commands []string, options *ConsoleOptions) (string, error) {
	password, err := req.Password()
	if err != nil {
		return "", err
	}

	ctx, cancel := context.WithTimeout(ctx, options.Timeout)
	defer cancel()

	var transcript string

	switch options.Via {
	case "", ViaTelnet:
		transcript, err = telnet.Session(ctx, req.Host(), &telnet.SessionOptions{
			User: req.User(), Password: password, EOL: options.EOL, Commands: commands,
			LoginWait: options.LoginWait, Pause: options.Pause,
		})
	case ViaSSH:
		transcript, err = Shell(ctx, req, password, commands, options.LoginWait, options.Pause)
	default:
		return "", fmt.Errorf("%w: via must be telnet or ssh, not %q", action.ErrArguments, options.Via)
	}

	return WithoutTerminalControl(transcript), err
}

// WriteTranscript shows the transcript of the commands an operator gave. A run hides the secrets it read, and a console
// lists others, such as the community, so this hides all those of the configuration.
func WriteTranscript(req *action.Request, transcript string) error {
	req.Config.Masker().Share(req.Masker)

	_, err := req.Write([]byte(transcript))

	return err
}

// Shell runs commands in an SSH shell of the device, logged in as its user with password, and returns what
// the shell printed: it waits loginWait for the greeting and pause after each command.
func Shell(ctx context.Context, req *action.Request, password string, commands []string, loginWait,
	pause time.Duration,
) (string, error) {
	client, err := sshclient.Dial(ctx, req.Host(), SSHOptions(req, req.User(), password))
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

// SSHOptions are the credentials of user and the SSH settings of the device configuration.
func SSHOptions(req *action.Request, user, password string) *sshclient.Options {
	return &sshclient.Options{
		User: user, Password: password, HostKeyAlgorithms: req.Device.SSH.HostKeyAlgorithms,
		KnownHosts:   req.Device.SSH.KnownHosts,
		KeyExchanges: req.Device.SSH.KeyExchanges, Ciphers: req.Device.SSH.Ciphers,
	}
}

// Seconds turns a pause or timeout argument into a duration: value seconds, fallback when it is not positive.
func Seconds(value int, fallback time.Duration) time.Duration {
	if value <= 0 {
		return fallback
	}

	return time.Duration(value) * time.Second
}

// WithoutTerminalControl removes the escape sequences consoles send to clear and move around the screen.
func WithoutTerminalControl(text string) string { return terminalControl.ReplaceAllString(text, "") }
