// Package airos manages Ubiquiti airOS radios over SSH, without a terminal.
package airos

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"os"
	"regexp"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/radio"
	"github.com/inode64/netbrida/internal/transport/sshclient"
)

const defaultTimeout = 120 * time.Second

// hostName is what the name may hold: it goes into a sed expression and single quotes on the radio.
var hostName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,62}$`)

// Specs returns the airOS radio functions.
func Specs() []*action.Spec {
	return append([]*action.Spec{
		{
			Run:      execute,
			Kind:     config.KindRadio,
			Name:     "exec",
			Families: families(),
			Change:   nil,
			Level:    config.LevelAdmin,
			Summary: "Run a command on the radio by SSH without a terminal and show its output; input sends a " +
				"file of this host as its standard input, such as cat > /tmp/file to copy it.",
			Params: []action.Param{
				{Name: "command", Description: "Command line to run.", Type: action.String, Required: true},
				{
					Name: "input", Description: "File on this host to send as the standard input.",
					Type: action.String, Required: false,
				},
				{
					Name: "timeout", Description: "Seconds for the whole command (default 120).",
					Type: action.Integer, Required: false,
				},
			},
		},
		{
			Run:      configure,
			Kind:     config.KindRadio,
			Name:     "configure",
			Families: families(),
			Change:   nil,
			Level:    config.LevelWrite,
			Summary: "Set the host name (resolv.host.1.name, if name is given) and the remote syslog towards " +
				"this server (port 514), save to flash with cfgmtd and apply as the Apply button of the web " +
				"does. Shows the changed lines; the radio keeps the previous file in /tmp/system.cfg.antes " +
				"until it reboots.",
			Params: []action.Param{
				{Name: "name", Description: "Host name of the radio.", Type: action.String, Required: false},
			},
		},
	}, uniformSpecs()...)
}

func families() []string { return []string{radio.AirOS} }

func execute(ctx context.Context, req *action.Request) error {
	var stdin io.Reader

	if input := req.Args.String("input"); input != "" {
		file, err := os.Open(input) //nolint:gosec // The operator names the file to send.
		if err != nil {
			return fmt.Errorf("%w: %w", action.ErrArguments, err)
		}

		defer file.Close() //nolint:errcheck // Read-only.

		stdin = file
	}

	timeout := defaultTimeout
	if seconds := req.Args.Int("timeout"); seconds > 0 {
		timeout = time.Duration(seconds) * time.Second
	}

	return run(ctx, req, req.Args.String("command"), stdin, timeout)
}

// run executes command and shows its output, also when it fails.
func run(ctx context.Context, req *action.Request, command string, stdin io.Reader, timeout time.Duration) error {
	password, err := req.Password()
	if err != nil {
		return err
	}

	output, err := runSSH(ctx, req, password, command, stdin, timeout)

	_, writeErr := req.Write([]byte(output))

	if err != nil {
		return err
	}

	return writeErr
}

// runSSH executes command with password and returns its output, also when it fails; errRefused marks a
// password the radio refused. With the configured password it uses the connection an earlier run left,
// when the process keeps them; a password being tried, as password does, always logs in.
func runSSH(ctx context.Context, req *action.Request, password, command string, stdin io.Reader,
	timeout time.Duration,
) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	var input []byte

	if stdin != nil {
		// Read once, so that a read retried on a new connection sends the same script.
		var err error

		input, err = io.ReadAll(stdin)
		if err != nil {
			return "", fmt.Errorf("%s: %w", command, err)
		}
	}

	configured, err := req.Password()
	if err != nil {
		return "", err
	}

	var output string

	open := func(ctx context.Context) (*sshSession, error) { return dialSSH(ctx, req, password) }
	work := func(session *sshSession) error {
		var runErr error

		output, runErr = session.run(ctx, command, input)

		return runErr
	}

	if password != configured {
		req.Release(ctx)

		session, err := open(ctx)
		if err != nil {
			return "", err
		}

		err = work(session)
		closeErr := session.Close(ctx)

		return output, errors.Join(err, closeErr)
	}

	return output, action.Keep(ctx, req, "ssh", open, work)
}

// sshSession is a logged-in SSH connection with the radio, which runs one command per channel.
type sshSession struct {
	client *sshclient.Client
}

func dialSSH(ctx context.Context, req *action.Request, password string) (*sshSession, error) {
	client, err := sshclient.Dial(ctx, req.Address(), &sshclient.Options{
		User: req.User(), Password: password, HostKeyAlgorithms: req.Device.SSH.HostKeyAlgorithms,
		KeyExchanges: req.Device.SSH.KeyExchanges, Ciphers: req.Device.SSH.Ciphers,
	})
	if errors.Is(err, sshclient.ErrAuth) {
		return nil, fmt.Errorf("%w: %w", errRefused, err)
	}

	if err != nil {
		return nil, err
	}

	return &sshSession{client: client}, nil
}

// Close ends the connection.
func (s *sshSession) Close(context.Context) error { return s.client.Close() }

// Alive reports whether the radio still answers on the connection.
func (s *sshSession) Alive(ctx context.Context) bool { return s.client.Alive(ctx) }

// run executes command, feeding it input when there is any, until ctx ends.
func (s *sshSession) run(ctx context.Context, command string, input []byte) (string, error) {
	var stdin io.Reader
	if input != nil {
		stdin = bytes.NewReader(input)
	}

	// Run has no context: closing the connection is what ends a command that hangs.
	stop := context.AfterFunc(ctx, func() { _ = s.client.Close() }) //nolint:errcheck // The timeout is reported.
	defer stop()

	output, err := s.client.Run(command, stdin)
	if ctx.Err() != nil {
		return output, fmt.Errorf("%s: %w", command, ctx.Err())
	}

	return output, err
}

func configure(ctx context.Context, req *action.Request) error {
	name := req.Args.String("name")
	if name != "" && !hostName.MatchString(name) {
		return fmt.Errorf("%w: %q is not a host name (letters, digits, '.', '_' and '-', up to 63)",
			action.ErrArguments, name)
	}

	server, err := req.Server(ctx)
	if err != nil {
		return err
	}

	script, err := configScript(name, server)
	if err != nil {
		return err
	}

	return run(ctx, req, "sh -s", strings.NewReader(script), defaultTimeout)
}

// configScript edits /tmp/system.cfg, the running configuration, saves it to flash with cfgmtd and applies it
// with rc.softrestart in the background, because it restarts the services the SSH session runs under.
func configScript(name, server string) (string, error) {
	address, err := netip.ParseAddr(server)
	if err != nil {
		return "", fmt.Errorf("%w: the syslog server %q is not an IP address", action.ErrArguments, server)
	}

	nameLine := ""
	if name != "" {
		nameLine = setLine("resolv.host.1.name", name)
	}

	return fileLine + copyLine + nameLine +
		"sed -i 's/^syslog.remote.status=.*/syslog.remote.status=enabled/' $f\n" +
		setLine("syslog.remote.ip", address.String()) +
		"diff $f.antes $f\n" + saveLine + applyLine, nil
}

// setLine replaces the line of key in $f, or adds it when missing. Callers check value.
func setLine(key, value string) string {
	return fmt.Sprintf("if grep -q '^%[1]s=' $f; then sed -i 's/^%[1]s=.*/%[1]s=%[2]s/' $f\n"+
		"else echo '%[1]s=%[2]s' >> $f; fi\n", key, value)
}
