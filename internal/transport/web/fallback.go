package web

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"sync/atomic"
)

// remoteError is the Op of the error a TLS handshake ends with when the device answers it with an alert.
const remoteError = "remote error"

// unverifiedDial makes the HTTPS connections of a session that does not verify the device's certificate. A
// device that answers the handshake with an alert gets a second one with TLS 1.1 at most, which the session
// keeps: a Yealink T27G with firmware 69.86 aborts any hello that carries signature_algorithms_cert, which Go
// sends from TLS 1.2 on. Without verification nothing proves the connection reaches the device, so the
// fallback gives an attacker nothing it lacks already; a session that verifies never falls back.
type unverifiedDial struct {
	dial   func(ctx context.Context, network, address string) (net.Conn, error)
	config *tls.Config
	legacy atomic.Bool
}

func (d *unverifiedDial) DialTLSContext(ctx context.Context, network, address string) (net.Conn, error) {
	return d.connect(ctx, network, address)
}

func (d *unverifiedDial) connect(ctx context.Context, network, address string) (*tls.Conn, error) {
	if d.legacy.Load() {
		return d.handshake(ctx, network, address, tls.VersionTLS11)
	}

	conn, err := d.handshake(ctx, network, address, 0)
	if !refused(err) {
		return conn, err
	}

	conn, retry := d.handshake(ctx, network, address, tls.VersionTLS11)
	if retry != nil {
		return nil, errors.Join(err, retry)
	}

	d.legacy.Store(true)

	return conn, nil
}

// handshake connects and completes TLS with maxVersion as the highest version, zero for the highest Go has.
func (d *unverifiedDial) handshake(ctx context.Context, network, address string, maxVersion uint16) (*tls.Conn, error) {
	conn, err := d.dial(ctx, network, address)
	if err != nil {
		return nil, err
	}

	config := d.config.Clone()
	config.MaxVersion = maxVersion

	host, _, err := net.SplitHostPort(address)
	if err == nil {
		config.ServerName = host
	}

	client := tls.Client(conn, config)

	handshakeContext, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()

	err = client.HandshakeContext(handshakeContext)
	if err != nil {
		_ = conn.Close() //nolint:errcheck // The handshake error tells more.

		return nil, err //nolint:wrapcheck // net/http wraps it with the request.
	}

	return client, nil
}

// refused reports a handshake the device answered with an alert.
func refused(err error) bool {
	failed, isOp := errors.AsType[*net.OpError](err)

	return isOp && failed.Op == remoteError
}
