package sshclient

import "context"

// DialAddress connects to a test server listening on address.
func DialAddress(ctx context.Context, address string, options *Options) (*Client, error) {
	return dial(ctx, address, options)
}

// Quote exposes the SCP path quoting.
func Quote(path string) string { return quote(path) }
