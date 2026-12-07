package web_test

import (
	"crypto/x509"
	"errors"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/hostlookup"
	"github.com/inode64/netbrida/internal/hostlookup/dnsfake"
	"github.com/inode64/netbrida/internal/transport/web"
)

func TestCustomDNSPreservesTLSHostnameVerification(t *testing.T) {
	t.Parallel()

	var requests atomic.Int32

	server := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
	}))
	defer server.Close()

	domain := server.Certificate().DNSNames[0]
	dns := dnsfake.Serve(t, map[string][]string{domain: {"127.0.0.1"}, "wrong.example.test": {"127.0.0.1"}})

	cfg, err := config.Parse([]byte("global: {dhcp: {type: none}}\ndevices: {}\n"))
	if err != nil {
		t.Fatal(err)
	}

	cfg.Global.DNS = config.DNS{Servers: []string{dns}, Timeout: time.Second, Disabled: false}
	ctx := hostlookup.WithConfig(t.Context(), cfg)

	_, port, err := net.SplitHostPort(host(server))
	if err != nil {
		t.Fatal(err)
	}

	ca := caFile(t, server.Certificate())
	for _, name := range []string{domain, "wrong.example.test"} {
		session, sessionErr := web.NewWithTLS(net.JoinHostPort(name, port), ca, false)
		if sessionErr != nil {
			t.Fatal(sessionErr)
		}

		session.UseHTTPS()
		_, err = session.Get(ctx, "/")

		var hostnameError x509.HostnameError
		if (name == domain && err != nil) || (name != domain && !errors.As(err, &hostnameError)) {
			t.Fatalf("TLS through custom DNS for %s: %v", name, err)
		}
	}

	if requests.Load() != 1 {
		t.Fatalf("wrong TLS hostname reached HTTP: %d requests", requests.Load())
	}
}
