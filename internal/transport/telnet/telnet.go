// Package telnet drives the telnet console of a device: a paced session that sends a login and a list of
// commands, and an expect-style dialog that waits for each prompt.
package telnet

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/inode64/netbrida/internal/hostlookup"
	"github.com/inode64/netbrida/internal/sleep"
)

// Telnet commands and options (RFC 854, 857 and 858).
const (
	cmdIAC  = 255
	cmdDont = 254
	cmdDo   = 253
	cmdWont = 252
	cmdWill = 251
	cmdSB   = 250
	cmdSE   = 240

	optionEcho = 1
	optionSGA  = 3
)

const (
	port           = "23"
	connectTimeout = 10 * time.Second
	readBuffer     = 4096
)

// ErrTimeout reports a prompt that did not arrive in time.
var ErrTimeout = errors.New("timed out waiting for the console")

// ErrClosed reports a console that closed the connection while a prompt was awaited.
var ErrClosed = errors.New("console closed the connection")

// EOL converts a configured line ending name (lf, crlf, cr) into its characters; fallback applies when empty.
func EOL(name, fallback string) string {
	switch name {
	case "crlf":
		return "\r\n"
	case "cr":
		return "\r"
	case "lf":
		return "\n"
	default:
		return fallback
	}
}

// Conn is a telnet connection whose received text, without negotiation, accumulates until consumed.
type Conn struct {
	conn    net.Conn
	readErr error
	notify  chan struct{}
	done    chan struct{}
	replied map[[2]byte]bool
	eol     string
	buffer  []byte
	// cut is the start of a negotiation whose rest has not come yet; only read uses it.
	cut     []byte
	mu      sync.Mutex
	writeMu sync.Mutex
}

// Dial connects to the console of host; lines sent end with eol.
func Dial(ctx context.Context, host, eol string) (*Conn, error) {
	return dial(ctx, net.JoinHostPort(host, port), eol)
}

func dial(ctx context.Context, address, eol string) (*Conn, error) {
	dialer := new(net.Dialer)
	dialer.Timeout = connectTimeout

	conn, err := hostlookup.Dial(ctx, dialer, "tcp", address)
	if err != nil {
		return nil, fmt.Errorf("telnet %s: %w", address, err)
	}

	return newConn(conn, eol), nil
}

func newConn(conn net.Conn, eol string) *Conn {
	console := &Conn{
		conn: conn, readErr: nil, notify: make(chan struct{}, 1), done: make(chan struct{}),
		replied: map[[2]byte]bool{}, eol: eol, buffer: nil, cut: nil, mu: sync.Mutex{}, writeMu: sync.Mutex{},
	}

	go console.read()

	return console
}

// Close ends the connection.
func (c *Conn) Close() error {
	err := c.conn.Close()
	<-c.done

	if err != nil && !errors.Is(err, net.ErrClosed) {
		return fmt.Errorf("close telnet: %w", err)
	}

	return nil
}

// Send writes text followed by the line ending.
func (c *Conn) Send(text string) error {
	return c.write([]byte(text + c.eol))
}

// Drain returns and forgets the text received so far.
func (c *Conn) Drain() string {
	c.mu.Lock()
	defer c.mu.Unlock()

	text := string(c.buffer)
	c.buffer = nil

	return text
}

// Expect waits until pattern matches the received text and returns the text up to the end of the match,
// which is consumed; on timeout or close the error comes with everything received.
func (c *Conn) Expect(ctx context.Context, pattern *regexp.Regexp, timeout time.Duration) (string, error) {
	timer := time.NewTimer(timeout)
	defer timer.Stop()

	for {
		c.mu.Lock()

		if match := pattern.FindIndex(c.buffer); match != nil {
			text := string(c.buffer[:match[1]])
			c.buffer = bytes.Clone(c.buffer[match[1]:])
			c.mu.Unlock()

			return text, nil
		}

		readErr := c.readErr
		c.mu.Unlock()

		if readErr != nil {
			return c.Drain(), fmt.Errorf("%w while waiting for %q", ErrClosed, pattern)
		}

		select {
		case <-c.notify:
		case <-timer.C:
			return c.Drain(), fmt.Errorf("%w %q", ErrTimeout, pattern)
		case <-ctx.Done():
			return c.Drain(), fmt.Errorf("waiting for %q: %w", pattern, ctx.Err())
		}
	}
}

// sendOpen sends line unless the console ended the connection: the first write to one that did still succeeds,
// and the command would pass for run.
func (c *Conn) sendOpen(line string) error {
	c.mu.Lock()
	ended := c.readErr != nil
	c.mu.Unlock()

	if ended {
		return fmt.Errorf("%w before every command was sent", ErrClosed)
	}

	return c.Send(line)
}

func (c *Conn) write(data []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	_, err := c.conn.Write(data)
	if err != nil {
		return fmt.Errorf("telnet write: %w", err)
	}

	return nil
}

func (c *Conn) read() {
	defer close(c.done)

	chunk := make([]byte, readBuffer)

	for {
		n, err := c.conn.Read(chunk)
		if n > 0 {
			text := c.filter(chunk[:n])

			c.mu.Lock()
			c.buffer = append(c.buffer, text...)
			c.mu.Unlock()
			c.signal()
		}

		if err != nil {
			c.mu.Lock()
			c.readErr = err
			c.mu.Unlock()
			c.signal()

			return
		}
	}
}

func (c *Conn) signal() {
	select {
	case c.notify <- struct{}{}:
	default:
	}
}

// filter removes the negotiation from data and answers it as a line-mode client: it accepts the echo and
// suppress-go-ahead options the console offers and refuses everything else, once per option.
func (c *Conn) filter(data []byte) []byte {
	data, c.cut = append(c.cut, data...), nil
	out := make([]byte, 0, len(data))

	for len(data) > 0 {
		start := bytes.IndexByte(data, cmdIAC)
		if start < 0 {
			return append(out, data...)
		}

		out = append(out, data[:start]...)
		data, out = c.command(data[start:], out)
	}

	return out
}

// command consumes the sequence that starts with IAC at the beginning of data; one cut by the end of the read
// waits for the next one.
func (c *Conn) command(data, out []byte) ([]byte, []byte) {
	if len(data) < 2 { //nolint:mnd // IAC and the command.
		c.wait(data)

		return nil, out
	}

	switch command := data[1]; {
	case command == cmdIAC:
		return data[2:], append(out, cmdIAC)
	case command == cmdSB:
		end := bytes.Index(data, []byte{cmdIAC, cmdSE})
		if end < 0 {
			c.wait(data)

			return nil, out
		}

		return data[end+2:], out
	case command >= cmdWill && command <= cmdDont:
		if len(data) < 3 { //nolint:mnd // IAC, the command and the option.
			c.wait(data)

			return nil, out
		}

		c.answer(command, data[2])

		return data[3:], out
	default:
		return data[2:], out
	}
}

// wait keeps data for the next read. A subnegotiation that never ends is dropped.
func (c *Conn) wait(data []byte) {
	if len(data) <= readBuffer {
		c.cut = bytes.Clone(data)
	}
}

func (c *Conn) answer(command, option byte) {
	key := [2]byte{command, option}
	if c.replied[key] {
		return
	}

	c.replied[key] = true

	var reply byte

	switch command {
	case cmdWill:
		reply = cmdDont
		if option == optionEcho || option == optionSGA {
			reply = cmdDo
		}
	case cmdDo:
		reply = cmdWont
	default:
		return
	}

	// A failed reply surfaces as a read or write error on the next exchange.
	_ = c.write([]byte{cmdIAC, reply, option}) //nolint:errcheck // See above.
}

// SessionOptions describe a paced console session.
type SessionOptions struct {
	User, Password, EOL string
	Commands            []string
	// LoginWait is the pause before the user and between the password and the first command.
	LoginWait time.Duration
	// Pause follows each command.
	Pause time.Duration
	// Timeout bounds the whole session.
	Timeout time.Duration
}

// Session logs in with fixed pauses, as an operator typing would, sends each command and returns the whole
// transcript without carriage returns. A command @PASSWORD@ sends the password, for consoles that ask for
// it again. Consoles close the connection at logout, so a close at the end is not an error.
func Session(ctx context.Context, host string, options *SessionOptions) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, options.Timeout)
	defer cancel()

	console, err := Dial(ctx, host, options.EOL)
	if err != nil {
		return "", err
	}

	return session(ctx, console, options)
}

func session(ctx context.Context, console *Conn, options *SessionOptions) (string, error) {
	var err error

	lines := append([]string{options.User, options.Password}, options.Commands...)
	waits := []time.Duration{options.LoginWait, loginPause, options.LoginWait}

	for index, line := range lines {
		wait := options.Pause
		if index < len(waits) {
			wait = waits[index]
		}

		err = sleep.For(ctx, wait)
		if err != nil {
			break
		}

		if line == "@PASSWORD@" {
			line = options.Password
		}

		err = console.sendOpen(line)
		if err != nil {
			break
		}
	}

	// The loop waits Pause before each command after the first, so the last one still needs its own.
	if err == nil && len(options.Commands) > 0 {
		err = sleep.For(ctx, options.Pause)
	}

	if err == nil {
		err = sleep.For(ctx, closePause)
	}

	transcript := console.Drain()

	closeErr := console.Close()
	if err == nil {
		err = closeErr
	}

	return strings.ReplaceAll(transcript, "\r", ""), err
}

const (
	loginPause = 2 * time.Second
	closePause = 2 * time.Second
)
