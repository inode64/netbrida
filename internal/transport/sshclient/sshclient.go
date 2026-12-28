// Package sshclient opens SSH sessions to device consoles: an interactive shell fed one command at a time,
// a single command, and legacy SCP copies.
package sshclient

import (
	"bufio"
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"

	"github.com/inode64/netbrida/internal/hostlookup"
	"github.com/inode64/netbrida/internal/sleep"
)

const (
	port           = "22"
	connectTimeout = 8 * time.Second
	terminalWidth  = 200
	terminalHeight = 50
	fileMode       = 0o644
	closePause     = 2 * time.Second
	statusOK       = 0
	statusWarning  = 1
)

// ErrSCP reports a refused or malformed SCP exchange.
var ErrSCP = errors.New("scp failed")

// ErrAuth marks a login the server refused, as opposed to a network or protocol failure.
var ErrAuth = errors.New("ssh login refused")

// ClientVersion is the identification netbrida sends to SSH servers.
const ClientVersion = "SSH-2.0-netbrida"

// Options are the credentials, trusted host keys and algorithm overrides for one device.
type Options struct {
	User, Password string
	// KnownHosts is an OpenSSH known_hosts file; empty uses ~/.ssh/known_hosts.
	KnownHosts string
	// HostKeyAlgorithms replaces the default list, which adds ssh-rsa to the secure algorithms because many
	// devices only have an RSA key; a device that closes when offered the full list may need ssh-rsa alone.
	HostKeyAlgorithms []string
	KeyExchanges      []string
	Ciphers           []string
}

// Client is an authenticated connection.
type Client struct {
	client *ssh.Client
}

// Dial verifies the host key before logging in with the password, also answering keyboard-interactive
// prompts with it. Unknown, changed and revoked host keys are rejected.
func Dial(ctx context.Context, host string, options *Options) (*Client, error) {
	return dial(ctx, net.JoinHostPort(host, port), options)
}

func dial(ctx context.Context, address string, options *Options) (*Client, error) {
	verify, err := hostKeyCallback(options.KnownHosts)
	if err != nil {
		return nil, err
	}

	config := clientConfig(options)
	config.User = options.User
	config.Auth = []ssh.AuthMethod{
		ssh.Password(options.Password),
		ssh.KeyboardInteractive(func(_, _ string, questions []string, _ []bool) ([]string, error) {
			answers := make([]string, len(questions))
			for index := range answers {
				answers[index] = options.Password
			}

			return answers, nil
		}),
	}
	config.HostKeyCallback = verify

	conn, err := connect(ctx, address)
	if err != nil {
		return nil, err
	}

	if len(options.HostKeyAlgorithms) == 0 {
		config.HostKeyAlgorithms = knownFirst(verify, address, conn.RemoteAddr(), config.HostKeyAlgorithms)
	}

	client, err := handshake(ctx, conn, address, config)
	// x/crypto/ssh reports a refused login only in the text of its error.
	if err != nil && strings.Contains(err.Error(), "unable to authenticate") {
		return nil, fmt.Errorf("%w: %w", ErrAuth, err)
	}

	if err != nil {
		return nil, err
	}

	return &Client{client: client}, nil
}

// HostKey is the host key a server presents: its algorithm and its SHA256 fingerprint, as ssh-keygen -l
// prints it.
type HostKey struct {
	Type, Fingerprint string
}

// ErrNoHostKey reports a server that took the connection and gave no host key, as one that offers none of
// the algorithms of the device configuration.
var ErrNoHostKey = errors.New("no host key")

// errKeyRead ends a handshake once the host key is read.
var errKeyRead = errors.New("host key read")

// ReadHostKey reads the host key of host without logging in: the connection ends within the key exchange,
// before authentication, so the server sees no login. Only the algorithms of options matter.
func ReadHostKey(ctx context.Context, host string, options *Options) (HostKey, error) {
	return readHostKey(ctx, net.JoinHostPort(host, port), options)
}

func readHostKey(ctx context.Context, address string, options *Options) (HostKey, error) {
	// A login takes the time the device needs, but a key exchange that has not ended by then never will.
	ctx, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()

	conn, err := connect(ctx, address)
	if err != nil {
		return HostKey{Type: "", Fingerprint: ""}, err
	}

	// The callback runs in the key exchange of the library; the channel hands its key over safely.
	read := make(chan HostKey, 1)
	config := clientConfig(options)
	config.HostKeyCallback = func(_ string, _ net.Addr, key ssh.PublicKey) error {
		read <- HostKey{Type: key.Type(), Fingerprint: ssh.FingerprintSHA256(key)}

		return errKeyRead
	}

	client, err := handshake(ctx, conn, address, config)
	if err == nil {
		_ = client.Close() //nolint:errcheck // The key ends the handshake; this cannot happen.
	}

	select {
	case key := <-read:
		return key, nil
	default:
		return HostKey{Type: "", Fingerprint: ""}, fmt.Errorf("%w: %w", ErrNoHostKey, err)
	}
}

// clientConfig is the configuration of a connection with the algorithms of options.
func clientConfig(options *Options) *ssh.ClientConfig {
	config := new(ssh.ClientConfig)
	// The cryptlib server of APC NMC cards drops the handshake when the client calls itself exactly
	// "SSH-2.0-Go", the library default; any other name works.
	config.ClientVersion = ClientVersion
	config.HostKeyAlgorithms = options.HostKeyAlgorithms

	if len(config.HostKeyAlgorithms) == 0 {
		config.HostKeyAlgorithms = slices.Concat(ssh.SupportedAlgorithms().HostKeys, []string{ssh.KeyAlgoRSA})
	}

	config.KeyExchanges = options.KeyExchanges
	config.Ciphers = options.Ciphers

	return config
}

func connect(ctx context.Context, address string) (net.Conn, error) {
	dialer := new(net.Dialer)
	dialer.Timeout = connectTimeout

	conn, err := hostlookup.Dial(ctx, dialer, "tcp", address)
	if err != nil {
		return nil, fmt.Errorf("ssh %s: %w", address, err)
	}

	return conn, nil
}

// handshake runs the SSH handshake over conn, which it closes when the handshake fails.
func handshake(ctx context.Context, conn net.Conn, address string, config *ssh.ClientConfig) (*ssh.Client, error) {
	// The handshake watches no context, and ClientConfig.Timeout is read only by ssh.Dial: closing the
	// connection when ctx ends is what stops a server that takes it and never answers.
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() }) //nolint:errcheck // ctx's error is reported.

	clientConn, channels, requests, err := ssh.NewClientConn(conn, address, config)
	if !stop() {
		err = ctx.Err()
	}

	if err != nil {
		_ = conn.Close() //nolint:errcheck // The handshake error is the one to report.

		return nil, fmt.Errorf("ssh %s: %w", address, err)
	}

	return ssh.NewClient(clientConn, channels, requests), nil
}

// noKey is a host key no server has.
type noKey struct{}

func (noKey) Type() string                        { return "none" }
func (noKey) Marshal() []byte                     { return nil }
func (noKey) Verify([]byte, *ssh.Signature) error { return errNoKey }

var errNoKey = errors.New("no key")

// knownFirst puts first the algorithms of the host keys known_hosts has of the server, as ssh does: a server with
// keys of several types gives the one of the first algorithm asked for, and one that known_hosts does not have
// would pass for a changed key.
func knownFirst(verify ssh.HostKeyCallback, address string, remote net.Addr, algorithms []string) []string {
	var mismatch *knownhosts.KeyError
	if !errors.As(verify(address, remote, noKey{}), &mismatch) {
		return algorithms
	}

	known := map[string]bool{}

	for _, key := range mismatch.Want {
		known[key.Key.Type()] = true
	}

	isKnown := func(algorithm string) bool {
		// An RSA key signs with several algorithms.
		if algorithm == ssh.KeyAlgoRSASHA256 || algorithm == ssh.KeyAlgoRSASHA512 {
			algorithm = ssh.KeyAlgoRSA
		}

		return known[algorithm]
	}
	rest := slices.DeleteFunc(slices.Clone(algorithms), isKnown)

	return slices.Concat(slices.DeleteFunc(slices.Clone(algorithms), func(algorithm string) bool {
		return !isKnown(algorithm)
	}), rest)
}

func hostKeyCallback(file string) (ssh.HostKeyCallback, error) {
	if file == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, fmt.Errorf("ssh known_hosts home directory: %w", err)
		}

		file = filepath.Join(home, ".ssh", "known_hosts")
	}

	verify, err := knownhosts.New(file)
	if err != nil {
		return nil, fmt.Errorf("ssh known_hosts %s: %w", file, err)
	}

	return verify, nil
}

// Alive sends a keepalive request, as ssh -o ServerAliveInterval does, and reports whether the server
// answered before ctx ended; a connection the server dropped without telling is closed.
func (c *Client) Alive(ctx context.Context) bool {
	answered := make(chan error, 1)

	go func() {
		// Any reply counts, a refusal of the request included: only a dead connection gives none.
		_, _, err := c.client.SendRequest("keepalive@openssh.com", true, nil)
		answered <- err
	}()

	select {
	case err := <-answered:
		return err == nil
	case <-ctx.Done():
		_ = c.Close() //nolint:errcheck // The connection is given up.

		return false
	}
}

// Close ends the connection.
func (c *Client) Close() error {
	err := c.client.Close()
	if err != nil && !errors.Is(err, net.ErrClosed) {
		return fmt.Errorf("close ssh: %w", err)
	}

	return nil
}

// Shell opens a terminal, as ssh -tt does, waits initial, sends each command followed by CR LF and pause, and
// returns the transcript without carriage returns. The session is closed after a last pause: consoles that
// never send an exit status are not an error.
func (c *Client) Shell(ctx context.Context, commands []string, initial, pause time.Duration) (string, error) {
	// Opening the session, the terminal and the shell waits for the server without a context. Only closing the
	// connection ends the wait: closing the session asks the server first.
	stop := context.AfterFunc(ctx, func() { _ = c.Close() }) //nolint:errcheck // ctx's error is reported.
	defer stop()

	session, err := c.client.NewSession()
	if err != nil {
		return "", fmt.Errorf("ssh session: %w", cmp.Or(ctx.Err(), err))
	}

	defer session.Close() //nolint:errcheck // Closed on purpose; the transcript is the result.

	var output buffer

	session.Stdout = &output
	session.Stderr = &output

	stdin, err := session.StdinPipe()
	if err != nil {
		return "", fmt.Errorf("ssh stdin: %w", err)
	}

	err = session.RequestPty("vt100", terminalHeight, terminalWidth, ssh.TerminalModes{})
	if err != nil {
		return "", fmt.Errorf("ssh terminal: %w", cmp.Or(ctx.Err(), err))
	}

	err = session.Shell()
	if err != nil {
		return "", fmt.Errorf("ssh shell: %w", cmp.Or(ctx.Err(), err))
	}

	err = sleep.For(ctx, initial)

	for _, command := range commands {
		if err != nil {
			break
		}

		_, err = io.WriteString(stdin, command+"\r\n")
		if err == nil {
			err = sleep.For(ctx, pause)
		}
	}

	if err == nil {
		err = sleep.For(ctx, closePause)
	}

	return strings.ReplaceAll(output.String(), "\r", ""), err
}

// Run executes command without a terminal, with stdin as its input, and returns its output and errors.
func (c *Client) Run(command string, stdin io.Reader) (string, error) {
	session, err := c.client.NewSession()
	if err != nil {
		return "", fmt.Errorf("ssh session: %w", err)
	}

	defer session.Close() //nolint:errcheck // Run has finished with the session.

	var output buffer

	session.Stdout = &output
	session.Stderr = &output
	session.Stdin = stdin

	err = session.Run(command)
	if err != nil {
		return output.String(), fmt.Errorf("ssh %q: %w", command, err)
	}

	return output.String(), nil
}

// Get copies remote into out with the legacy SCP protocol, as scp -O does, and returns its size. Some
// devices end the transfer with a failure status even after sending the whole file, which the caller
// judges by the size.
func (c *Client) Get(remote string, out io.Writer) (int64, error) {
	session, stdin, reader, err := c.scp("scp -f " + quote(remote))
	if err != nil {
		return 0, err
	}

	defer session.Close() //nolint:errcheck // The copy result is what matters.

	_, err = stdin.Write([]byte{statusOK})
	if err != nil {
		return 0, fmt.Errorf("scp request: %w", err)
	}

	header, err := reader.ReadString('\n')
	if err != nil {
		return 0, fmt.Errorf("scp header: %w", err)
	}

	size, err := parseHeader(header)
	if err != nil {
		return 0, err
	}

	_, err = stdin.Write([]byte{statusOK})
	if err != nil {
		return 0, fmt.Errorf("scp request: %w", err)
	}

	copied, err := io.CopyN(out, reader, size)
	if err != nil {
		return copied, fmt.Errorf("scp data: %w", err)
	}

	// The status after the data and the exit status are informative only; see the function comment.
	_, _ = reader.ReadByte()             //nolint:errcheck // See above.
	_, _ = stdin.Write([]byte{statusOK}) //nolint:errcheck // See above.
	_ = stdin.Close()                    //nolint:errcheck // See above.
	_ = session.Wait()                   //nolint:errcheck // See above.

	return copied, nil
}

// Put copies size bytes of source to remote with the legacy SCP protocol.
func (c *Client) Put(remote string, source io.Reader, size int64) error {
	session, stdin, reader, err := c.scp("scp -t " + quote(remote))
	if err != nil {
		return err
	}

	defer session.Close() //nolint:errcheck // The copy result is what matters.

	err = status(reader)
	if err == nil {
		_, err = fmt.Fprintf(stdin, "C%04o %d %s\n", fileMode, size, path.Base(remote))
	}

	if err == nil {
		err = status(reader)
	}

	if err == nil {
		_, err = io.CopyN(stdin, source, size)
	}

	if err == nil {
		_, err = stdin.Write([]byte{statusOK})
	}

	if err == nil {
		err = status(reader)
	}

	if err != nil {
		return fmt.Errorf("scp put %s: %w", remote, err)
	}

	_ = stdin.Close()  //nolint:errcheck // The device confirmed the data; see Get.
	_ = session.Wait() //nolint:errcheck // See Get.

	return nil
}

func (c *Client) scp(command string) (*ssh.Session, io.WriteCloser, *bufio.Reader, error) {
	session, err := c.client.NewSession()
	if err != nil {
		return nil, nil, nil, fmt.Errorf("ssh session: %w", err)
	}

	stdin, err := session.StdinPipe()
	if err == nil {
		var stdout io.Reader

		stdout, err = session.StdoutPipe()
		if err == nil {
			err = session.Start(command)
			if err == nil {
				return session, stdin, bufio.NewReader(stdout), nil
			}
		}
	}

	_ = session.Close() //nolint:errcheck // The setup error is the one to report.

	return nil, nil, nil, fmt.Errorf("start %s: %w", command, err)
}

func status(reader *bufio.Reader) error {
	code, err := reader.ReadByte()
	if err != nil {
		return fmt.Errorf("scp status: %w", err)
	}

	if code == statusOK {
		return nil
	}

	message, _ := reader.ReadString('\n') //nolint:errcheck // The status code already reports the failure.

	return fmt.Errorf("%w: %s", ErrSCP, strings.TrimSpace(message))
}

func parseHeader(header string) (int64, error) {
	if header != "" && (header[0] == statusWarning || header[0] == statusWarning+1) {
		return 0, fmt.Errorf("%w: %s", ErrSCP, strings.TrimSpace(header[1:]))
	}

	fields := strings.Fields(header)
	if len(fields) < 3 || !strings.HasPrefix(fields[0], "C") {
		return 0, fmt.Errorf("%w: unexpected header %q", ErrSCP, strings.TrimSpace(header))
	}

	size, err := strconv.ParseInt(fields[1], 10, 64)
	if err != nil || size < 0 {
		return 0, fmt.Errorf("%w: bad size in %q", ErrSCP, strings.TrimSpace(header))
	}

	return size, nil
}

var plainPath = regexp.MustCompile(`^[A-Za-z0-9._/][A-Za-z0-9._/-]*$`)

// quote leaves a plain path bare, as OpenSSH scp sends it: APC NMC cards do not parse shell quotes and look
// for a file named with them. Other paths are quoted for a shell.
func quote(text string) string {
	if plainPath.MatchString(text) {
		return text
	}

	return "'" + strings.ReplaceAll(text, "'", `'\''`) + "'"
}

// buffer is a bytes.Buffer safe for the concurrent writes of stdout and stderr.
type buffer struct {
	data bytes.Buffer
	mu   sync.Mutex
}

func (b *buffer) Write(data []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	n, err := b.data.Write(data)
	if err != nil {
		return n, fmt.Errorf("buffer: %w", err)
	}

	return n, nil
}

func (b *buffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()

	return b.data.String()
}
