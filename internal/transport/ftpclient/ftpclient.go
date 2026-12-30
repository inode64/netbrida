// Package ftpclient copies files to and from devices over FTP, such as the network cards of APC UPSs,
// whose firmware and configuration files travel that way.
package ftpclient

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/textproto"
	"sync"
	"time"

	"github.com/jlaffaye/ftp"

	"github.com/inode64/netbrida/internal/hostlookup"
	"github.com/inode64/netbrida/internal/sleep"
)

const (
	port = "21"
	// idleTimeout bounds each read and write, as the socket timeout of Python's ftplib does: a firmware
	// upload may take minutes, but the device never stays silent that long.
	idleTimeout    = 120 * time.Second
	connectTimeout = 10 * time.Second
	// The network card of an APC UPS has a single FTP session and takes about a second to let go of the previous
	// one, even of a connection that only looked whether the port was open.
	busyTries = 5
	busyPause = 3 * time.Second
)

// Client is a logged-in FTP connection in binary mode.
type Client struct {
	conn   *ftp.ServerConn
	stop   func() bool
	opened []net.Conn
	idle   time.Duration
	mu     sync.Mutex
}

// Dial connects to address, which may omit the port, and logs in. A device that greets with 421, busy with another
// session, is asked again for a while. Ending ctx closes the control and data connections, which interrupts a
// transfer in progress.
func Dial(ctx context.Context, address, user, password string) (*Client, error) {
	return dial(ctx, address, user, password, sleep.For)
}

func dial(
	ctx context.Context, address, user, password string, wait func(context.Context, time.Duration) error,
) (*Client, error) {
	_, _, err := net.SplitHostPort(address)
	if err != nil {
		address = net.JoinHostPort(address, port)
	}

	client, err := greeted(ctx, address, wait)
	if err != nil {
		return nil, err
	}

	err = client.conn.Login(user, password)
	if err != nil {
		_ = client.Close() //nolint:errcheck // The login error is the one to report.

		return nil, fmt.Errorf("ftp login on %s: %w", address, err)
	}

	return client, nil
}

// greeted connects, waiting between tries while the device is busy.
func greeted(
	ctx context.Context, address string, wait func(context.Context, time.Duration) error,
) (*Client, error) {
	for try := 1; ; try++ {
		client, err := connect(ctx, address)
		if err == nil {
			return client, nil
		}

		if try == busyTries || !busy(err) {
			return nil, err
		}

		waitErr := wait(ctx, busyPause)
		if waitErr != nil {
			return nil, errors.Join(err, waitErr)
		}
	}
}

// busy reports whether err is the 421 greeting, which comes before any login.
func busy(err error) bool {
	refused, ok := errors.AsType[*textproto.Error](err)

	return ok && refused.Code == ftp.StatusNotAvailable
}

// connect opens the control connection and reads the greeting.
func connect(ctx context.Context, address string) (*Client, error) {
	client := &Client{conn: nil, stop: nil, opened: nil, idle: idleTimeout, mu: sync.Mutex{}}
	client.stop = context.AfterFunc(ctx, client.closeAll)

	// Passive mode without EPSV, as ftplib uses with IPv4: the cards do not know EPSV.
	conn, err := ftp.Dial(address, ftp.DialWithDialFunc(client.dialFunc(ctx)), ftp.DialWithDisabledEPSV(true))
	if err != nil {
		client.stop()
		client.closeAll()

		return nil, fmt.Errorf("ftp %s: %w", address, err)
	}

	client.conn = conn

	return client, nil
}

// Close logs out and ends the connection.
func (c *Client) Close() error {
	c.stop()

	err := c.conn.Quit()
	c.closeAll()

	if err != nil && !errors.Is(err, net.ErrClosed) {
		return fmt.Errorf("ftp quit: %w", err)
	}

	return nil
}

// Retrieve copies remote into out and returns its size.
func (c *Client) Retrieve(remote string, out io.Writer) (int64, error) {
	response, err := c.conn.Retr(remote)
	if err != nil {
		return 0, fmt.Errorf("ftp get %s: %w", remote, err)
	}

	size, copyErr := io.Copy(out, response)
	closeErr := response.Close()

	if copyErr != nil {
		return size, fmt.Errorf("ftp get %s: %w", remote, copyErr)
	}

	if closeErr != nil {
		return size, fmt.Errorf("ftp get %s: %w", remote, closeErr)
	}

	return size, nil
}

// Store copies source to remote.
func (c *Client) Store(remote string, source io.Reader) error {
	err := c.conn.Stor(remote, source)
	if err != nil {
		return fmt.Errorf("ftp put %s: %w", remote, err)
	}

	return nil
}

// List returns the names in dir.
func (c *Client) List(dir string) ([]string, error) {
	names, err := c.conn.NameList(dir)
	if err != nil {
		return nil, fmt.Errorf("ftp list %s: %w", dir, err)
	}

	return names, nil
}

func (c *Client) dialFunc(ctx context.Context) func(network, address string) (net.Conn, error) {
	return func(network, address string) (net.Conn, error) {
		dialer := new(net.Dialer)
		dialer.Timeout = connectTimeout

		conn, err := hostlookup.Dial(ctx, dialer, network, address)
		if err != nil {
			return nil, fmt.Errorf("connect %s: %w", address, err)
		}

		c.mu.Lock()
		c.opened = append(c.opened, conn)
		c.mu.Unlock()

		return &idleConn{Conn: conn, idle: c.idle}, nil
	}
}

func (c *Client) closeAll() {
	c.mu.Lock()
	defer c.mu.Unlock()

	for _, conn := range c.opened {
		_ = conn.Close() //nolint:errcheck // Already closed connections report errors that mean nothing here.
	}

	c.opened = nil
}

// idleConn fails a read or write that waits longer than idle.
type idleConn struct {
	net.Conn

	idle time.Duration
}

func (c *idleConn) Read(data []byte) (int, error) {
	err := c.SetReadDeadline(time.Now().Add(c.idle))
	if err != nil {
		return 0, fmt.Errorf("set deadline: %w", err)
	}

	// io.EOF must reach io.Copy and bufio unwrapped.
	return c.Conn.Read(data) //nolint:wrapcheck // See above.
}

func (c *idleConn) Write(data []byte) (int, error) {
	err := c.SetWriteDeadline(time.Now().Add(c.idle))
	if err != nil {
		return 0, fmt.Errorf("set deadline: %w", err)
	}

	return c.Conn.Write(data) //nolint:wrapcheck // Errors stay as net reports them, as for Read.
}
