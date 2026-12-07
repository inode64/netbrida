package hostlookup

import (
	"context"
	"fmt"
	"net"

	"github.com/inode64/netbrida/internal/config"
)

type resolverKey struct{}

// WithConfig gives every connection in an invocation the same DHCP and DNS resolution policy.
func WithConfig(ctx context.Context, cfg *config.Config) context.Context {
	if resolver, ok := ctx.Value(resolverKey{}).(*Resolver); ok && resolver.cfg == cfg {
		return ctx
	}

	return context.WithValue(ctx, resolverKey{}, New(cfg))
}

// Lookup shares the invocation snapshot when present, or starts one for a standalone request.
func Lookup(ctx context.Context, cfg *config.Config, name string) (Target, error) {
	resolver, ok := ctx.Value(resolverKey{}).(*Resolver)
	if !ok || resolver.cfg != cfg {
		resolver = New(cfg)
	}

	return resolver.Lookup(ctx, name)
}

// Host resolves a connection's host while leaving its original name available for TLS and SSH verification.
func Host(ctx context.Context, host string) (string, error) {
	resolver, ok := ctx.Value(resolverKey{}).(*Resolver)
	if !ok {
		return host, nil
	}

	target, err := resolver.Lookup(ctx, host)
	if err != nil {
		return "", err
	}

	return target.IP.String(), nil
}

// Dial connects through the invocation's resolver, retaining the transport's timeout and other dial options.
func Dial(ctx context.Context, dialer *net.Dialer, network, address string) (net.Conn, error) {
	if dialer.Timeout > 0 {
		limited, cancel := context.WithTimeout(ctx, dialer.Timeout)
		defer cancel()

		ctx = limited
	}

	if !dialer.Deadline.IsZero() {
		limited, cancel := context.WithDeadline(ctx, dialer.Deadline)
		defer cancel()

		ctx = limited
	}

	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("destination %s: %w", address, err)
	}

	host, err = Host(ctx, host)
	if err != nil {
		return nil, err
	}

	conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(host, port))
	if err != nil {
		return nil, fmt.Errorf("connect %s: %w", address, err)
	}

	return conn, nil
}
