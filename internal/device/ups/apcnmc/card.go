package apcnmc

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/transport/sshclient"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/transport/telnet"
)

const (
	probeTimeout  = 5 * time.Second
	promptTimeout = 30 * time.Second
	sshPort       = "22"
	ftpPort       = "21"
	configINI     = "config.ini"
	commandExit   = "exit"
	// codeReboot is the answer to a change the card applies after its next reboot.
	codeReboot    = "E002"
	commandSystem = "system"
	commandSNMP   = "snmp"
	commandDate   = "date"
	// commandReboot skips the confirmation prompt.
	commandReboot  = "reboot -Y"
	backRetry      = 15 * time.Second
	backLimitCard  = 10 * time.Minute
	firstBackPause = 30 * time.Second
)

var (
	// errRefused reports a password the card refused.
	errRefused = errors.New("the card refused the password")
	// errSession wraps a failure after the login, when the commands may already have reached the card.
	errSession = errors.New("console session")
	// errResult reports a command the card answered with an error code.
	errResult = errors.New("the card refused the command")
)

var (
	userPrompt     = regexp.MustCompile(`User Name\s*:`)
	passwordPrompt = regexp.MustCompile(`Password\s*:`)
	// commandPrompt is the console prompt, the user name and ">" alone on its line, such as "apc>".
	commandPrompt = regexp.MustCompile(`(?m)^[A-Za-z0-9._@-]+> ?$`)
	afterLogin    = regexp.MustCompile(`(?m)^[A-Za-z0-9._@-]+> ?$|User Name\s*:`)
	// resultCode is the answer the console prints to a command, such as "E000: Success".
	resultCode = regexp.MustCompile(`(?m)^(E\d{3}):\s*(.*)$`)
)

// consoleRunner logs in with password, runs commands and returns the transcript; errRefused marks a refused
// password and errSession a failure once logged in.
type consoleRunner func(ctx context.Context, password string, commands []string) (string, error)

// transfer copies files of the card by FTP or SCP.
type transfer interface {
	Name() string
	Get(ctx context.Context, remote string) ([]byte, error)
	Put(ctx context.Context, remote string, data []byte) error
}

// card is one network management card and the ways to reach it, which the tests replace.
type card struct {
	req     *action.Request
	console consoleRunner
	files   func(ctx context.Context) (transfer, error)
	// firstPause, retry and limit pace the wait for the card after a reboot.
	firstPause, retry, limit time.Duration
}

func newCard(req *action.Request) *card {
	c := &card{req: req, console: nil, files: nil, firstPause: firstBackPause, retry: backRetry, limit: backLimitCard}
	c.console = c.realConsole
	c.files = c.realFiles

	return c
}

// realConsole uses SSH when the card offers it, else telnet.
func (c *card) realConsole(ctx context.Context, password string, commands []string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, consoleTimeout)
	defer cancel()

	if reachable(ctx, c.req.Address(), sshPort) {
		return c.sshConsole(ctx, password, commands)
	}

	conn, err := telnet.Dial(ctx, c.req.Address(), telnet.EOL(c.req.Device.Telnet.EOL, "\r"))
	if err != nil {
		return "", err
	}

	return promptSession(ctx, conn, c.req.User(), password, commands)
}

func (c *card) sshConsole(ctx context.Context, password string, commands []string) (string, error) {
	transcript, err := uniform.Shell(ctx, c.req, password, slices.Concat(commands, []string{commandExit}), loginWait,
		defaultPause)
	if errors.Is(err, sshclient.ErrAuth) {
		return "", fmt.Errorf("%w: %w", errRefused, err)
	}

	if err != nil && transcript != "" {
		err = fmt.Errorf("%w: %w", errSession, err)
	}

	return clean(transcript), err
}

// realFiles uses FTP when the card offers it, else SCP, as NMC3 cards often only do.
func (c *card) realFiles(ctx context.Context) (transfer, error) { //nolint:ireturn // FTP or SCP.
	if reachable(ctx, c.req.Address(), ftpPort) {
		return &ftpTransfer{req: c.req}, nil
	}

	return &scpTransfer{req: c.req}, nil
}

// line is the part of a telnet connection a console session uses.
type line interface {
	Send(text string) error
	Expect(ctx context.Context, pattern *regexp.Regexp, timeout time.Duration) (string, error)
	Close() error
}

// promptSession logs in waiting for each prompt, so a refused password ends the session instead of turning
// the commands into more login attempts, which the card counts towards locking the account. It then sends
// each command after the prompt and logs out.
func promptSession(ctx context.Context, conn line, user, password string, commands []string) (string, error) {
	defer conn.Close() //nolint:errcheck // The session result is what matters.

	var transcript []byte

	steps := []struct {
		pattern *regexp.Regexp
		send    string
	}{{userPrompt, user}, {passwordPrompt, password}}

	for _, step := range steps {
		text, err := conn.Expect(ctx, step.pattern, promptTimeout)
		transcript = append(transcript, text...)

		if err == nil {
			err = conn.Send(step.send)
		}

		if err != nil {
			return clean(string(transcript)), fmt.Errorf("login: %w", err)
		}
	}

	text, err := conn.Expect(ctx, afterLogin, promptTimeout)
	if err != nil {
		return clean(string(transcript) + text), fmt.Errorf("login: %w", err)
	}

	if userPrompt.MatchString(text) {
		return "", errRefused
	}

	// The password line is left out: the card echoes asterisks, but a transcript must never risk it.
	transcript = []byte(text)

	for _, command := range commands {
		err = conn.Send(command)
		if err == nil {
			text, err = conn.Expect(ctx, commandPrompt, promptTimeout)
			transcript = append(transcript, text...)
		}

		if err != nil {
			return clean(string(transcript)), fmt.Errorf("%w: %s: %w", errSession, firstWord(command), err)
		}
	}

	_ = conn.Send(commandExit) //nolint:errcheck // The commands are done; the card closes the connection.

	return clean(string(transcript)), nil
}

func clean(text string) string {
	return uniform.WithoutTerminalControl(strings.ReplaceAll(text, "\r", ""))
}

// reachable reports whether the card accepts a TCP connection on port.
func reachable(ctx context.Context, host, port string) bool {
	dialer := new(net.Dialer)
	dialer.Timeout = probeTimeout

	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return false
	}

	_ = conn.Close() //nolint:errcheck // The connection was the probe.

	return true
}

// result returns the answer code the card printed after command, and an error unless it is a success: E000
// Success, E001 Successfully Issued or E002 Success, reboot required.
func result(transcript, command string) (string, error) {
	start := strings.Index(transcript, command)
	if start < 0 {
		return "", fmt.Errorf("%w: no answer to %q", errUnexpected, firstWord(command))
	}

	match := resultCode.FindStringSubmatch(transcript[start:])
	if match == nil {
		return "", fmt.Errorf("%w: no answer code after %q", errUnexpected, firstWord(command))
	}

	switch match[1] {
	case "E000", "E001", codeReboot:
		return match[1], nil
	default:
		return match[1], fmt.Errorf("%w: %s %s: %s", errResult, firstWord(command), match[1],
			strings.TrimSpace(match[2]))
	}
}

// firstWord names a command in messages without its arguments, which may carry a password.
func firstWord(command string) string {
	word, _, _ := strings.Cut(command, " ")

	return word
}

type ftpTransfer struct{ req *action.Request }

func (*ftpTransfer) Name() string { return viaFTP }

func (t *ftpTransfer) Get(ctx context.Context, remote string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, copyTimeout)
	defer cancel()

	var data bytes.Buffer

	_, err := fetch(ctx, t.req, viaFTP, remote, &data)

	return data.Bytes(), err
}

func (t *ftpTransfer) Put(ctx context.Context, remote string, data []byte) error {
	ctx, cancel := context.WithTimeout(ctx, copyTimeout)
	defer cancel()

	client, err := dialFTP(ctx, t.req)
	if err != nil {
		return err
	}

	err = client.Store(remote, bytes.NewReader(data))
	closeErr := client.Close()

	if err != nil {
		return err
	}

	return closeErr
}

type scpTransfer struct{ req *action.Request }

func (*scpTransfer) Name() string { return viaSCP }

func (t *scpTransfer) Get(ctx context.Context, remote string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, copyTimeout)
	defer cancel()

	var data bytes.Buffer

	_, err := fetch(ctx, t.req, viaSCP, remote, &data)

	return data.Bytes(), err
}

func (t *scpTransfer) Put(ctx context.Context, remote string, data []byte) error {
	ctx, cancel := context.WithTimeout(ctx, copyTimeout)
	defer cancel()

	client, err := dialSSH(ctx, t.req)
	if err != nil {
		return err
	}

	err = client.Put(remote, bytes.NewReader(data), int64(len(data)))
	closeErr := client.Close()

	if err != nil {
		return fmt.Errorf("%w (an NMC3 ends every SCP copy with a failure status: check the event log of the "+
			"card)", err)
	}

	return closeErr
}
