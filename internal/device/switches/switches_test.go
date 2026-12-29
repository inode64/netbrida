package switches_test

import (
	"context"
	"errors"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/device/switches"
	"github.com/inode64/netbrida/internal/device/switches/switchtest"
	"github.com/inode64/netbrida/internal/secret"
	"github.com/inode64/netbrida/internal/transport/web"
)

func TestDetectRecognizesEachLoginPage(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		page, server, want string
	}{
		// A TP-Link router or access point, such as the one that passed for a switch on a real network.
		{
			page:   `<script src="js/su/su.js"></script><form id="form-login" method="post" action="/cgi-bin/luci">`,
			server: "TP-LINK HTTPD/1.0", want: switches.Unknown,
		},
		{page: `<frame src="/logon/LogonRpm.htm">`, server: "", want: switches.TPLinkLegacy},
		{page: `<frame src="frames/Menu.htm">`, server: "", want: switches.TPLinkLegacy},
		{page: `<script src="js/su/su.js"></script>`, server: "", want: switches.TPLinkNew},
		{page: `<title>MikroTik SwOS</title><script>read("/sys.b")</script>`, server: "", want: switches.SwOS},
		{page: `<script src="login_view.js"></script>`, server: "", want: switches.DGS2000},
		{page: `<input name="encryptedpw">`, server: "", want: switches.DGS1210},
		{page: `<form action="login.asp"><input name="UsernamePassword">`, server: "", want: switches.FSS3900},
		{page: `<script src="lib/deviceid.js"></script><form action="/config/login">`, server: "", want: switches.FSIES3110},
		{page: `<html>login</html>`, server: "Management Switch Web Server 0.01", want: switches.DGS1510},
		{page: `<html>printer</html>`, server: "", want: switches.Unknown},
	} {
		t.Run(test.want+" "+test.server, func(t *testing.T) {
			t.Parallel()

			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
				if test.server != "" {
					writer.Header().Set("Server", test.server)
				}

				_, _ = writer.Write([]byte(test.page)) //nolint:errcheck // Test server.
			}))
			defer server.Close()

			family, err := switches.Detect(t.Context(), web.New(strings.TrimPrefix(server.URL, "http://")))
			if err != nil || family != test.want {
				t.Fatalf("Detect = %q, %v; want %q", family, err, test.want)
			}
		})
	}
}

// An address may name the port of the HTTPS web, which answers HTTP with 400.
func TestDetectAtAnHTTPSPort(t *testing.T) {
	t.Parallel()

	server := httptest.NewUnstartedServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = writer.Write([]byte(`<frame src="/logon/LogonRpm.htm">`)) //nolint:errcheck // Test server.
	}))
	server.Config.ErrorLog = log.New(io.Discard, "", 0)
	server.StartTLS()
	t.Cleanup(server.Close)

	session, err := web.NewWithTLS(strings.TrimPrefix(server.URL, "https://"), "", true)
	if err != nil {
		t.Fatal(err)
	}

	family, err := switches.Detect(t.Context(), session)
	if err != nil || family != switches.TPLinkLegacy || !session.HTTPS() {
		t.Fatalf("Detect = %q, %v, HTTPS %t", family, err, session.HTTPS())
	}
}

// Only the header of the web tells a DGS-1510: without it the family is not known, which is not to be of none.
func TestDetectTellsAnAnswerThatWasLost(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Method == http.MethodHead {
			panic(http.ErrAbortHandler)
		}

		_, _ = writer.Write([]byte("<html>login</html>")) //nolint:errcheck // Test server.
	}))
	t.Cleanup(server.Close)

	family, err := switches.Detect(t.Context(), web.New(strings.TrimPrefix(server.URL, "http://")))
	if err == nil {
		t.Fatalf("Detect = %q without the header; want an error", family)
	}
}

// webSession is a session that logs out by the web of the switch.
type webSession struct{ web *web.Session }

func (*webSession) ChangePassword(context.Context, *secret.Masker, string, string, string) error {
	return nil
}

func (*webSession) Save(context.Context) error { return nil }

func (*webSession) Token() string { return "" }

func (s *webSession) Logout(ctx context.Context) error {
	_, err := s.web.Get(ctx, "/logout")

	return err
}

// A run cancelled while the switch takes a file frees the web session all the same.
func TestEndingLogsOutOfACancelledRun(t *testing.T) {
	t.Parallel()

	var logouts atomic.Int32

	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, request *http.Request) {
		if request.URL.Path == "/logout" {
			logouts.Add(1)
		}
	}))
	t.Cleanup(server.Close)

	family := &switches.Family{
		CheckConsole: nil, CloseStale: nil, Name: switches.DGS1210,
		Login: func(_ context.Context, client *web.Session, _, _ string) (switches.Session, error) {
			return &webSession{web: client}, nil
		},
	}
	req, _ := switchtest.Request(t, switches.DGS1210, strings.TrimPrefix(server.URL, "http://"), t.TempDir(),
		action.NewArgs())

	ctx, cancel := context.WithCancel(t.Context())

	err := switches.Ending(ctx, req, family, func(*webSession) error {
		cancel()

		return ctx.Err()
	})
	if !errors.Is(err, context.Canceled) || logouts.Load() != 1 {
		t.Errorf("Ending() of a cancelled run = %v with %d logouts; want one", err, logouts.Load())
	}
}

func TestBriefHidesTokensOnOneLine(t *testing.T) {
	t.Parallel()

	got := switches.Brief("ok\r\nGambit="+strings.Repeat("AB", 20)+"\nend", 100)
	if got != "okGambit=<G>end" {
		t.Fatalf("Brief = %q", got)
	}
}
