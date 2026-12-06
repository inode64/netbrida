package switches

import (
	"crypto/tls"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/inode64/netbrida/internal/transport/web"
)

const probePage = `<script src="js/su/su.js"></script>`

func probeSession(t *testing.T, trusted bool) (*web.Session, *atomic.Int32) {
	t.Helper()

	requests := new(atomic.Int32)
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		requests.Add(1)

		_, _ = io.WriteString(writer, probePage) //nolint:errcheck // Test server.
	}))
	t.Cleanup(server.Close)

	var file string

	if trusted {
		file = filepath.Join(t.TempDir(), "ca.pem")
		data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Headers: nil, Bytes: server.Certificate().Raw})

		err := os.WriteFile(file, data, 0o600)
		if err != nil {
			t.Fatal(err)
		}
	}

	session, err := web.NewWithTLS(strings.TrimPrefix(server.URL, "https://"), file, false)
	if err != nil {
		t.Fatal(err)
	}

	return session, requests
}

func TestHTTPSProbeUsesConfiguredCAAndRejectsUntrustedCertificates(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name, family string
		requests     int32
	}{
		{"untrusted", "", 0},
		{"trusted", TPLinkNew, 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			trusted := test.requests == 1
			session, requests := probeSession(t, trusted)

			family, err := classify(t.Context(), session, probePage)
			if family != test.family || requests.Load() != test.requests || session.HTTPS() != trusted {
				t.Fatalf("probe: family %q, HTTPS %t, requests %d, error %v",
					family, session.HTTPS(), requests.Load(), err)
			}

			var certificateError *tls.CertificateVerificationError

			if !trusted && !errors.As(err, &certificateError) {
				t.Fatalf("untrusted probe error = %v; want a certificate error", err)
			}

			if trusted && err != nil {
				t.Fatal(err)
			}
		})
	}
}

func TestHTTPSProbeSkipsVerificationOnlyWhenConfigured(t *testing.T) {
	t.Parallel()

	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(writer, probePage) //nolint:errcheck // Test server.
	}))
	t.Cleanup(server.Close)

	session, err := web.NewWithTLS(strings.TrimPrefix(server.URL, "https://"), "", true)
	if err != nil {
		t.Fatal(err)
	}

	family, err := classify(t.Context(), session, probePage)
	if err != nil || family != TPLinkNew || !session.HTTPS() {
		t.Fatalf("probe without verification: family %q, HTTPS %t, error %v", family, session.HTTPS(), err)
	}
}
