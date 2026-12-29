package unifi_test

import (
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/transport/unificlient"
)

func TestAmbiguousSiteStopsBeforeDeviceAccess(t *testing.T) {
	t.Parallel()

	for _, page := range []string{
		`{"count":1,"totalCount":1,"data":[{"internalReference":"default"}]}`,
		`{"count":2,"totalCount":2,"data":[{"internalReference":"default","id":"` + siteID + `"},
 {"internalReference":"default","id":"` + deviceID + `"}]}`,
		`{"count":0,"totalCount":1,"data":[]}`,
	} {
		cfg := fixture(t, false, func(out http.ResponseWriter, req *http.Request) {
			if req.URL.Path != prefix+"/sites" || req.Method != http.MethodGet {
				t.Errorf("unexpected %s", req.URL.Path)
			}

			reply(t, out, page)
		})

		_, err := invoke(t, cfg, "reboot", config.LevelAdmin, action.NewArgs())
		if !errors.Is(err, unificlient.ErrUnexpected) {
			t.Error(err)
		}
	}
}

func twoPages(t *testing.T, duplicate bool) *config.Config {
	t.Helper()

	const base = "/integration/v1"

	cfg := fixture(t, false, func(out http.ResponseWriter, req *http.Request) {
		if req.Method != http.MethodGet || req.Header.Get("X-Api-Key") != credential {
			t.Error("expected authenticated GET")
		}

		switch req.URL.Path {
		case base + "/sites":
			reply(t, out, sitePage)
		case base + "/sites/" + siteID + "/devices":
			switch req.URL.Query().Get("offset") {
			case "0":
				other := strings.Replace(deviceRow, apMAC, hiddenMAC, 1)
				if !duplicate {
					other = strings.Replace(other, deviceID, siteID, 1)
				}

				reply(t, out, `{"count":1,"totalCount":2,"data":[`+other+"]}")
			case "1":
				reply(t, out, `{"count":1,"offset":1,"totalCount":2,"data":[`+deviceRow+"]}")
			default:
				t.Error(req.URL.RawQuery)
			}
		default:
			t.Error(req.URL.Path)
		}
	})

	ctrl := cfg.UniFi["primary"]
	if ctrl == nil {
		t.Fatal("missing controller fixture")
	}

	ctrl.Standalone = true

	return cfg
}

func TestStandaloneChecksEveryDevicePage(t *testing.T) {
	t.Parallel()

	for _, duplicate := range []bool{false, true} {
		cfg := twoPages(t, duplicate)

		got, err := invoke(t, cfg, "status", config.LevelRead, action.NewArgs())
		if duplicate && !errors.Is(err, unificlient.ErrUnexpected) ||
			!duplicate && (err != nil || !strings.Contains(got, apMAC)) {
			t.Errorf("duplicate %t: %q, %v", duplicate, got, err)
		}
	}
}

func TestPendingDeviceDoesNotOverrideATruncatedResponse(t *testing.T) {
	t.Parallel()
	cfg := official(t, map[string]string{
		prefix + "/pending-devices": `{"count":1,"totalCount":2,"data":[{"macAddress":"` + apMAC + `",
 "adoptionTargetSiteIds":["` + siteID + `"],"supported":true,"state":"PENDING_ADOPTION"}]}`,
	})

	_, err := invoke(t, cfg, "adopt", config.LevelAdmin, action.NewArgs())
	if !errors.Is(err, unificlient.ErrUnexpected) {
		t.Error(err)
	}
}

func TestLocalAdoptionRequiresAnExplicitPendingRecord(t *testing.T) {
	t.Parallel()

	for _, extra := range []string{"", `,"adopted":true`, `,"adopted":false},{"mac":"` + apMAC + `","adopted":true`} {
		cfg := fixture(t, true, func(out http.ResponseWriter, req *http.Request) {
			switch req.URL.Path {
			case loginPath, logoutPath:
				reply(t, out, localOK)
			case localDevice:
				reply(t, out, `{"meta":{"rc":"ok"},"data":[{"mac":"`+apMAC+`","state":2`+extra+`}]}`)
			default:
				t.Error(req.URL.Path)
			}
		})

		_, err := invoke(t, cfg, "adopt", config.LevelAdmin, action.NewArgs())
		if !errors.Is(err, unificlient.ErrMissing) {
			t.Error(err)
		}
	}
}
