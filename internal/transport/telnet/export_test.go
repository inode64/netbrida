package telnet

import (
	"context"
	"io"
)

// Play exposes the dialog player to the tests, which run their console on a random port.
func Play(ctx context.Context, console *Conn, steps []Step, out io.Writer) error {
	return play(ctx, console, steps, out)
}

// SessionAddress runs a paced session on a test console listening on address.
func SessionAddress(ctx context.Context, address string, options *SessionOptions) (string, error) {
	return session(ctx, address, options)
}

// DialAddress connects to a test console listening on address.
func DialAddress(ctx context.Context, address, eol string) (*Conn, error) {
	return dial(ctx, address, eol)
}
