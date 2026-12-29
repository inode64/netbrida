package unifi_test

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/catalog"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/transport/unificlient"
)

const (
	credential = "sample-controller-credential"
	siteID     = "00000000-0000-4000-8000-000000000001"
	deviceID   = "00000000-0000-4000-8000-000000000002"
	prefix     = "/proxy/network/integration/v1"
	devices    = prefix + "/sites/" + siteID + "/devices"
	detail     = devices + "/" + deviceID
	apMAC      = "00:00:5e:00:53:01"
	sitePage   = `{"count":1,"totalCount":1,"data":[{"internalReference":"default","id":"` + siteID + `"}]}`
	deviceRow  = `{"macAddress":"` + apMAC + `","id":"` + deviceID +
		`","model":"U7","state":"ONLINE","firmwareVersion":"7.1"}`
	onePage = `{"count":1,"totalCount":1,"data":[` + deviceRow + `]}`
	localOK = `{"meta":{"rc":"ok"},"data":[]}`
)

func fixture(t *testing.T, local bool, handler http.HandlerFunc) *config.Config {
	t.Helper()
	srv := httptest.NewTestServer(t, handler)
	srv.StartTLS()

	file := filepath.Join(t.TempDir(), "credential")

	err := os.WriteFile(file, []byte(credential+"\n"), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	auth := "api_key_file: " + file
	if local {
		auth = "user: operator, password_file: " + file
	}

	cfg, err := config.Parse([]byte(fmt.Sprintf(`unifi:
  primary: {address: %s, site: default, tls: {skip_verify: true}, %s}
devices:
  ap1: {type: unifi, family: ap, address: 192.0.2.1, unifi: {controller: primary, mac: '00-00-5e-00-53-01'}}
`, srv.Listener.Addr(), auth)))
	if err != nil {
		t.Fatal(err)
	}

	return cfg
}

func invoke(t *testing.T, cfg *config.Config, function string, limit config.Level, args action.Args) (string, error) {
	t.Helper()

	cat, err := catalog.New()
	if err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer

	err = cat.Run(
		t.Context(),
		&action.Invocation{
			Config:   cfg,
			Access:   nil,
			Progress: nil,
			Out:      &out,
			Args:     args,
			Device:   "ap1",
			Function: function,
			Limit:    limit,
		},
	)

	return out.String(), err
}

func reply(t *testing.T, out http.ResponseWriter, body string) {
	t.Helper()

	_, err := io.WriteString(out, body)
	if err != nil {
		t.Error(err)
	}
}

func official(t *testing.T, paths map[string]string) *config.Config {
	t.Helper()

	return fixture(t, false, func(out http.ResponseWriter, request *http.Request) {
		if request.Method != http.MethodGet || request.Header.Get("X-Api-Key") != credential {
			t.Error("expected authenticated GET")
		}

		switch request.URL.Path {
		case prefix + "/sites":
			reply(t, out, sitePage)
		default:
			body, ok := paths[request.URL.Path]
			if !ok {
				t.Errorf("unexpected path %s", request.URL.Path)
			}

			reply(t, out, body)
		}
	})
}

func TestControllerReads(t *testing.T) {
	t.Parallel()

	cfg := official(
		t,
		map[string]string{
			devices:                       onePage,
			detail + "/statistics/latest": `{"uptimeSec":61}`,
			prefix + "/info":              `{"applicationVersion":"10.6"}`,
		},
	)
	for function, want := range map[string]string{"check": "10.6", "status": "ONLINE", "uptime": "00:01:01"} {
		got, err := invoke(t, cfg, function, config.LevelRead, action.NewArgs())
		if err != nil || !strings.Contains(got, want) {
			t.Errorf("%s = %q, %v", function, got, err)
		}
	}
}

func TestRejectsIncompleteInventory(t *testing.T) {
	t.Parallel()

	for _, bad := range []string{
		`{"count":0,"totalCount":2,"data":[]}`,
		`{"data":[` + deviceRow + `],` + credential,
		`{"count":2,"totalCount":2,"data":[` + deviceRow + "," + deviceRow + "]}",
	} {
		cfg := official(t, map[string]string{devices: bad})

		got, err := invoke(t, cfg, "status", config.LevelRead, action.NewArgs())
		if !errors.Is(err, unificlient.ErrUnexpected) || got != "" || strings.Contains(err.Error(), credential) {
			t.Errorf("partial read: %q, %v", got, err)
		}
	}
}

func TestLocalLogsOutEvenOnFailure(t *testing.T) {
	t.Parallel()

	var closed atomic.Int32

	cfg := fixture(t, true, func(out http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case loginPath:
			out.Header().Set("Set-Cookie", "unifises=example-session; Path=/; Secure")
			reply(t, out, localOK)
		case localDevice:
			if request.Header.Get("Cookie") == "" {
				t.Error("missing session")
			}

			reply(t, out, `{"meta":{"rc":"error","msg":"example-session"}}`)
		case logoutPath:
			closed.Add(1)
			reply(t, out, localOK)
		default:
			t.Error(request.URL.Path)
		}
	})

	got, err := invoke(t, cfg, "status", config.LevelRead, action.NewArgs())
	if !errors.Is(err, unificlient.ErrUnexpected) || strings.Contains(err.Error(), "example-session") || got != "" ||
		closed.Load() != 1 {
		t.Errorf("output %q, error %v, closed %d", got, err, closed.Load())
	}
}

func TestInvalidController(t *testing.T) {
	t.Parallel()

	const input = `unifi:
  primary: {address: 192.0.2.5, site: default, api_key_file: /example}
devices:
  ap1: {type: unifi, family: ap, address: 192.0.2.1, unifi: {controller: primary, mac: '00:00:5e:00:53:01'}}
`
	for value, change := range map[string]string{
		"default": "../other", "/example": "relative",
		"api_key_file": "password_file", "controller: primary": "controller: unknown",
		"type: unifi": "type: phone", apMAC: "invalid",
	} {
		_, err := config.Parse([]byte(strings.ReplaceAll(input, value, change)))
		if !errors.Is(err, config.ErrInvalid) {
			t.Errorf("accepted %s", change)
		}
	}
}

func TestOnlyDirectClientsAndMatchingDetails(t *testing.T) {
	t.Parallel()

	cfg := official(t, map[string]string{
		devices: onePage,
		prefix + "/sites/" + siteID + "/clients": `{"totalCount":2,"count":2,"data":[
 {"type":"WIRELESS","uplinkDeviceId":"` + deviceID + `","macAddress":"00:00:5e:00:53:03","ipAddress":"192.0.2.3"},
 {"type":"WIRED","uplinkDeviceId":"` + siteID + `","macAddress":"00:00:5e:00:53:04","ipAddress":"192.0.2.4"}]}`,
		detail: `{"macAddress":"` + apMAC + `","id":"` + deviceID + `","interfaces":{
 "ports":[{"idx":3,"speedMbps":1000,"state":"UP","poe":{"enabled":true,"state":"LIMITED"}}],
 "radios":[{"frequencyGHz":5,"channel":44,"channelWidthMHz":80}]}}`,
		detail + "/statistics/latest": `{"cpuUtilizationPct":0,"memoryUtilizationPct":25,"uplink":{"rxRateBps":54321}}`,
	})
	for function, want := range map[string]string{
		"clients": clientIP, "interfaces": "1000M", "radio": "44", "poe": "LIMITED",
		"statistics": "54321", "uplink": "54321",
	} {
		got, err := invoke(t, cfg, function, config.LevelRead, action.NewArgs())
		if err != nil || !strings.Contains(got, want) || strings.Contains(got, "192.0.2.4") {
			t.Errorf("%s = %q, %v", function, got, err)
		}
	}
}

func TestLocalAP(t *testing.T) {
	t.Parallel()

	const row = `{"meta":{"rc":"ok"},"data":[{"adopted":true,"mac":"` + apMAC + `","state":1,
 "vap_table":[{"essid":"Lab","radio":"ng","channel":11,"num_sta":0,"state":"RUN","x_passphrase":"private-value"}],
 "port_table":[],"uplink":{"name":"eth0","speed":1000,"up":true,"tx_bytes-r":10.25},
 "radio_table":[{"radio":"ng","ht":"20","channel":"auto"},{"radio":"na","ht":40,"channel":44}],
 "radio_table_stats":[{"radio":"ng","channel":11}],"system-stats":{"cpu":"2.3","mem":"48.1"},
 "lldp_table":[{"chassis_id":"00:00:5e:00:53:02","port_id":"Gi1"}]}]}`

	cfg := fixture(t, true, func(out http.ResponseWriter, req *http.Request) {
		switch req.URL.Path {
		case loginPath, logoutPath:
			reply(t, out, localOK)
		case localDevice:
			reply(t, out, row)
		case "/api/s/default/stat/sta":
			reply(
				t,
				out,
				`{"meta":{"rc":"ok"},"data":[{"mac":"00:00:5e:00:53:03","ap_mac":"`+apMAC+`","ip":"192.0.2.3"}]}`,
			)
		default:
			t.Error(req.URL.Path)
		}
	})
	for function, want := range map[string]string{
		"ssids":   "Lab",
		"clients": clientIP, "interfaces": "eth0", "radio": "11", "neighbors": "Gi1", "statistics": "2.3", "uplink": "82",
	} {
		got, err := invoke(t, cfg, function, config.LevelRead, action.NewArgs())
		if err != nil || !strings.Contains(got, want) || strings.Contains(got, "private-value") {
			t.Errorf("%s = %q, %v", function, got, err)
		}
	}
}

func TestDeniedReadDoesNotContactController(t *testing.T) {
	t.Parallel()
	cfg := fixture(t, false, func(http.ResponseWriter, *http.Request) { t.Error("contact before permission check") })

	_, err := invoke(t, cfg, "clients", config.LevelNone, action.NewArgs())
	if !errors.Is(err, action.ErrDenied) {
		t.Fatal(err)
	}
}
