package web

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"time"

	"github.com/inode64/netbrida/internal/hostlookup"
)

// ErrNoCertificate reports a TLS server that presented no certificate.
var ErrNoCertificate = errors.New("no certificate")

// Certificate is the certificate the HTTPS of a device presents.
type Certificate struct {
	NotAfter time.Time
	// Fingerprint is the SHA256 of the certificate, written as ssh-keygen writes those of keys.
	Fingerprint     string
	Subject, Issuer string
}

// ReadCertificate reads the certificate host presents on port, without trusting it or not: what matters is
// whether it changes, so a self-signed or expired one is read as any other.
func ReadCertificate(ctx context.Context, host, port string) (Certificate, error) {
	none := Certificate{NotAfter: time.Time{}, Fingerprint: "", Subject: "", Issuer: ""}

	ctx, cancel := context.WithTimeout(ctx, connectTimeout)
	defer cancel()

	dialer := new(net.Dialer)
	address := net.JoinHostPort(host, port)

	conn, err := hostlookup.Dial(ctx, dialer, "tcp", address)
	if err != nil {
		return none, fmt.Errorf("tls %s: %w", address, err)
	}

	config := legacyTLS()
	// codeql[go/disabled-certificate-check] The certificate is read to be compared, never trusted.
	config.InsecureSkipVerify = true //nolint:gosec // Read to be compared, never trusted.

	// A name asks the server for its certificate; an address is no server name.
	_, err = netip.ParseAddr(host)
	if err != nil {
		config.ServerName = host
	}

	client := tls.Client(conn, config)
	defer client.Close() //nolint:errcheck // Nothing was sent that a close could lose.

	err = client.HandshakeContext(ctx)
	if err != nil {
		return none, fmt.Errorf("tls %s: %w", address, err)
	}

	chain := client.ConnectionState().PeerCertificates
	if len(chain) == 0 {
		return none, fmt.Errorf("tls %s: %w", address, ErrNoCertificate)
	}

	sum := sha256.Sum256(chain[0].Raw)

	return Certificate{
		NotAfter: chain[0].NotAfter, Fingerprint: "SHA256:" + base64.RawStdEncoding.EncodeToString(sum[:]),
		Subject: chain[0].Subject.String(), Issuer: chain[0].Issuer.String(),
	}, nil
}
