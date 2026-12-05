package switches_test

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/inode64/netbrida/internal/device/switches"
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

func TestBriefHidesTokensOnOneLine(t *testing.T) {
	t.Parallel()

	got := switches.Brief("ok\r\nGambit="+strings.Repeat("AB", 20)+"\nend", 100)
	if got != "okGambit=<G>end" {
		t.Fatalf("Brief = %q", got)
	}
}
