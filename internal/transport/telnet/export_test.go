package telnet

import (
	"context"
	"io"
	"net"
)

// Play exposes the dialog player to the tests, which run their console on a random port.
func Play(ctx context.Context, console *Conn, steps []Step, out io.Writer) error {
	return play(ctx, console, steps, out)
}

// NewConn talks to a test console on the other end of conn.
func NewConn(conn net.Conn, eol string) *Conn { return newConn(conn, eol) }

// RunSession runs a paced session on a test console.
func RunSession(ctx context.Context, console *Conn, options *SessionOptions) (string, error) {
	return session(ctx, console, options)
}

// DialAddress connects to a test console listening on address.
func DialAddress(ctx context.Context, address, eol string) (*Conn, error) {
	return dial(ctx, address, eol)
}
