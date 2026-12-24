package web_test

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/inode64/netbrida/internal/transport/web"
)

const loopbackIP = "127.0.0.1"

func certificateServer(t *testing.T, template *x509.Certificate) (*httptest.Server, *atomic.Int32) {
	t.Helper()

	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	der, err := x509.CreateCertificate(rand.Reader, template, template, public, private)
	if err != nil {
		t.Fatal(err)
	}

	certificate := new(tls.Certificate)
	certificate.Certificate = [][]byte{der}
	certificate.PrivateKey = private
	requests := new(atomic.Int32)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
	}))
	server.TLS = new(tls.Config)
	server.TLS.Certificates = []tls.Certificate{*certificate}
	server.StartTLS()
	t.Cleanup(server.Close)

	return server, requests
}

func TestTLSChecksTrustedCertificateNameAndValidity(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name, address string
		before, after time.Duration
		requests      int32
	}{
		{"valid", loopbackIP, -time.Hour, time.Hour, 1},
		{"wrong name", "192.0.2.1", -time.Hour, time.Hour, 0},
		{"expired", loopbackIP, -time.Hour, -time.Minute, 0},
		{"not yet valid", loopbackIP, time.Minute, time.Hour, 0},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			certificate := new(x509.Certificate)
			certificate.SerialNumber = big.NewInt(1)
			certificate.NotBefore = time.Now().Add(test.before)
			certificate.NotAfter = time.Now().Add(test.after)
			certificate.KeyUsage = x509.KeyUsageDigitalSignature
			certificate.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			certificate.IPAddresses = []net.IP{net.ParseIP(test.address)}
			server, requests := certificateServer(t, certificate)

			session, err := web.NewWithTLS(host(server), caFile(t, server.Certificate()), false)
			if err != nil {
				t.Fatal(err)
			}

			session.UseHTTPS()
			_, err = session.Post(t.Context(), "/login", web.Values("password", "secret"))

			if requests.Load() != test.requests || (err == nil) != (test.requests == 1) {
				t.Fatalf("%s certificate: error %v, requests %d; want %d requests",
					test.name, err, requests.Load(), test.requests)
			}

			var certificateError *tls.CertificateVerificationError

			if err != nil && !errors.As(err, &certificateError) {
				t.Fatalf("%s certificate: error %v; want a certificate error", test.name, err)
			}
		})
	}
}

func TestTLSRejectsInvalidCAFiles(t *testing.T) {
	t.Parallel()

	file := filepath.Join(t.TempDir(), "ca.pem")

	_, err := web.NewWithTLS("device.example", file, false)
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing CA file: %v", err)
	}

	err = os.WriteFile(file, []byte("not a certificate"), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	_, err = web.NewWithTLS("device.example", file, false)
	if !errors.Is(err, web.ErrCA) {
		t.Fatalf("invalid CA file: %v", err)
	}
}

func TestTLSRejectsCertificateOutsideConfiguredTrustStore(t *testing.T) {
	t.Parallel()

	trusted := httptest.NewTLSServer(nil)
	defer trusted.Close()

	certificate := new(x509.Certificate)
	certificate.SerialNumber = big.NewInt(1)
	certificate.NotBefore = time.Now().Add(-time.Hour)
	certificate.NotAfter = time.Now().Add(time.Hour)
	certificate.IPAddresses = []net.IP{net.ParseIP(loopbackIP)}
	server, requests := certificateServer(t, certificate)

	session, err := web.NewWithTLS(host(server), caFile(t, trusted.Certificate()), false)
	if err != nil {
		t.Fatal(err)
	}

	session.UseHTTPS()
	_, err = session.Post(t.Context(), "/login", web.Values("password", "secret"))

	var authorityError x509.UnknownAuthorityError

	if !errors.As(err, &authorityError) || requests.Load() != 0 {
		t.Fatalf("substituted certificate: error %v, requests %d; want rejection before HTTP", err, requests.Load())
	}
}

func TestTLSSkipVerifyAcceptsOldSelfSignedCertificates(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name, address string
		before, after time.Duration
	}{
		{"expired", loopbackIP, -time.Hour, -time.Minute},
		{"without the address", "192.0.2.1", -time.Hour, time.Hour},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			certificate := new(x509.Certificate)
			certificate.SerialNumber = big.NewInt(1)
			certificate.NotBefore = time.Now().Add(test.before)
			certificate.NotAfter = time.Now().Add(test.after)
			certificate.IPAddresses = []net.IP{net.ParseIP(test.address)}
			server, requests := certificateServer(t, certificate)

			strict, err := web.NewWithTLS(host(server), "", false)
			if err != nil {
				t.Fatal(err)
			}

			strict.UseHTTPS()

			_, err = strict.Get(t.Context(), "/")
			if err == nil || requests.Load() != 0 {
				t.Fatalf("verified session: error %v, requests %d; want rejection", err, requests.Load())
			}

			lenient, err := web.NewWithTLS(host(server), "", true)
			if err != nil {
				t.Fatal(err)
			}

			lenient.UseHTTPS()

			_, err = lenient.Get(t.Context(), "/")
			if err != nil || requests.Load() != 1 {
				t.Fatalf("session without verification: error %v, requests %d; want 1", err, requests.Load())
			}
		})
	}
}

func TestTLSRefusesCAFileWithSkipVerify(t *testing.T) {
	t.Parallel()

	_, err := web.NewWithTLS("device.example", "/etc/netbrida/certs/device.pem", true)
	if !errors.Is(err, web.ErrTrust) {
		t.Fatalf("CA file and skip verify: %v; want ErrTrust", err)
	}
}

// An expired self-signed certificate is read as any other, and nothing is requested.
func TestReadCertificateReadsAnyCertificate(t *testing.T) {
	t.Parallel()

	template := new(x509.Certificate)
	template.SerialNumber = big.NewInt(1)
	template.Subject.CommonName = "ups"
	template.NotBefore = time.Now().Add(-time.Hour)
	template.NotAfter = time.Now().Add(-time.Minute).Truncate(time.Second)
	server, requests := certificateServer(t, template)

	hostName, port, err := net.SplitHostPort(host(server))
	if err != nil {
		t.Fatal(err)
	}

	read, err := web.ReadCertificate(t.Context(), hostName, port)

	want := sha256.Sum256(server.TLS.Certificates[0].Certificate[0])
	if err != nil || read.Fingerprint != "SHA256:"+base64.RawStdEncoding.EncodeToString(want[:]) ||
		read.Subject != "CN=ups" || read.Issuer != "CN=ups" || !read.NotAfter.Equal(template.NotAfter) ||
		requests.Load() != 0 {
		t.Fatalf("ReadCertificate = %+v, %v after %d requests", read, err, requests.Load())
	}

	// Plain HTTP is no certificate.
	plain := httptest.NewServer(http.NotFoundHandler())
	t.Cleanup(plain.Close)

	hostName, port, err = net.SplitHostPort(plain.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	_, err = web.ReadCertificate(t.Context(), hostName, port)
	if err == nil {
		t.Fatal("ReadCertificate read a certificate from plain HTTP")
	}
}

// signatureAlgorithmsCert is the extension of the hello a Yealink T27G with firmware 69.86 aborts the handshake
// for.
const signatureAlgorithmsCert = 50

// errCertAlgorithms is how the picky server refuses a hello.
var errCertAlgorithms = errors.New("hello with signature_algorithms_cert")

// pickyServer serves HTTPS and answers with an alert any hello that carries signature_algorithms_cert, as a
// T27G with firmware 69.86 does. It counts the hellos and the requests.
func pickyServer(t *testing.T) (*httptest.Server, *atomic.Int32, *atomic.Int32) {
	t.Helper()

	hellos, requests := new(atomic.Int32), new(atomic.Int32)
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		requests.Add(1)
	}))
	// The refused handshakes would be logged.
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.TLS = new(tls.Config)
	server.TLS.MinVersion = tls.VersionTLS11 //nolint:gosec // The fallback speaks TLS 1.1.
	server.TLS.GetConfigForClient = func(hello *tls.ClientHelloInfo) (*tls.Config, error) {
		hellos.Add(1)

		if slices.Contains(hello.Extensions, signatureAlgorithmsCert) {
			return nil, errCertAlgorithms
		}

		return nil, nil //nolint:nilnil // nil keeps the server's configuration.
	}
	server.StartTLS()
	t.Cleanup(server.Close)

	return server, hellos, requests
}

// A device that refuses the hello of a session without verification gets another with TLS 1.1 at most, which
// the session keeps; a session that verifies never falls back.
func TestTLSFallsBackForUnverifiedDevicesThatRefuseTheHello(t *testing.T) {
	t.Parallel()

	server, hellos, requests := pickyServer(t)

	lenient, err := web.NewWithTLS(host(server), "", true)
	if err != nil {
		t.Fatal(err)
	}

	lenient.UseHTTPS()

	for range 2 {
		_, err = lenient.Get(t.Context(), "/")
		if err != nil {
			t.Fatal(err)
		}
	}

	if hellos.Load() != 3 || requests.Load() != 2 {
		t.Fatalf("session without verification: %d hellos, %d requests; want 3 and 2", hellos.Load(),
			requests.Load())
	}

	strict, err := web.NewWithTLS(host(server), caFile(t, server.Certificate()), false)
	if err != nil {
		t.Fatal(err)
	}

	strict.UseHTTPS()

	_, err = strict.Get(t.Context(), "/")
	if err == nil || hellos.Load() != 4 || requests.Load() != 2 {
		t.Fatalf("verified session: error %v, %d hellos, %d requests; want an error after one hello", err,
			hellos.Load(), requests.Load())
	}
}

// The certificate of a device that refuses the first hello is read with the second one, as its sessions connect.
func TestReadCertificateFallsBackAsSessionsDo(t *testing.T) {
	t.Parallel()

	server, hellos, _ := pickyServer(t)

	address, port, err := net.SplitHostPort(host(server))
	if err != nil {
		t.Fatal(err)
	}

	read, err := web.ReadCertificate(t.Context(), address, port)
	if err != nil || read.Fingerprint == "" || hellos.Load() != 2 {
		t.Fatalf("ReadCertificate = %+v, %v after %d hellos", read, err, hellos.Load())
	}
}
