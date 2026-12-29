package unifi_test

import (
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
)

func TestRefusedChangesDoNotConnect(t *testing.T) {
	t.Parallel()

	cfg := fixture(t, false, func(http.ResponseWriter, *http.Request) { t.Error("contact before validation") })
	for _, function := range []string{"adopt", "reboot", "poe-cycle"} {
		_, err := invoke(t, cfg, function, config.LevelRead, action.NewArgs())
		if !errors.Is(err, action.ErrDenied) {
			t.Errorf("%s: %v", function, err)
		}
	}

	args := action.NewArgs()
	args.Set("port", -1)

	_, err := invoke(t, cfg, "poe-cycle", config.LevelWrite, args)
	if !errors.Is(err, action.ErrArguments) {
		t.Error(err)
	}
}

func TestRebootNeedsShorterUptime(t *testing.T) {
	t.Parallel()

	var changes atomic.Int32

	cfg := fixture(t, false, func(out http.ResponseWriter, req *http.Request) {
		switch req.URL.Path {
		case prefix + "/sites":
			reply(t, out, sitePage)
		case devices:
			reply(t, out, onePage)
		case detail + "/statistics/latest":
			if changes.Load() == 0 {
				reply(t, out, `{"uptimeSec":1000}`)
			} else {
				reply(t, out, `{"uptimeSec":30}`)
			}
		case detail + "/actions":
			expectPost(t, req, `{"action":"RESTART"}`)
			changes.Add(1)
			out.WriteHeader(http.StatusNoContent)
		default:
			t.Error(req.URL.Path)
		}
	})

	got, err := invoke(t, cfg, "reboot", config.LevelAdmin, action.NewArgs())
	if err != nil || !strings.Contains(got, "verified") || changes.Load() != 1 {
		t.Errorf("%q, %v", got, err)
	}
}

func expectPost(t *testing.T, req *http.Request, want string) {
	t.Helper()

	data, err := io.ReadAll(req.Body)
	if err != nil || req.Method != http.MethodPost || string(data) != want {
		t.Errorf("%s %q, %v", req.Method, data, err)
	}
}

func TestPowerCycleNotRetried(t *testing.T) {
	t.Parallel()

	var changes atomic.Int32

	cfg := fixture(t, false, func(out http.ResponseWriter, req *http.Request) {
		switch req.URL.Path {
		case prefix + "/sites":
			reply(t, out, sitePage)
		case devices:
			reply(t, out, onePage)
		case detail:
			reply(t, out, `{"macAddress":"`+apMAC+`","id":"`+deviceID+`","interfaces":{
 "ports":[{"idx":3,"poe":{"enabled":true,"state":"UP"}}]}}`)
		case detail + "/interfaces/ports/3/actions":
			expectPost(t, req, `{"action":"POWER_CYCLE"}`)
			changes.Add(1)
			out.WriteHeader(http.StatusBadGateway)
		default:
			t.Error(req.URL.Path)
		}
	})
	args := action.NewArgs()
	args.Set("port", 3)

	got, err := invoke(t, cfg, "poe-cycle", config.LevelWrite, args)
	if err == nil || !strings.Contains(err.Error(), "not verified") || changes.Load() != 1 || got != "" {
		t.Errorf("%q %v", got, err)
	}
}

func TestAdoptOnlyOnEligibleSite(t *testing.T) {
	t.Parallel()

	var changes atomic.Int32

	for _, site := range []string{deviceID, siteID} {
		cfg := fixture(t, false, func(out http.ResponseWriter, req *http.Request) {
			switch req.URL.Path {
			case prefix + "/sites":
				reply(t, out, sitePage)
			case prefix + "/pending-devices":
				reply(t, out, `{"count":1,"totalCount":1,"data":[{"macAddress":"`+apMAC+`",
 "adoptionTargetSiteIds":["`+site+`"],"supported":true,"state":"PENDING_ADOPTION"}]}`)
			case devices:
				if req.Method == http.MethodPost {
					expectPost(t, req, `{"ignoreDeviceLimit":false,"macAddress":"`+apMAC+`"}`)
					changes.Add(1)
					reply(t, out, deviceRow)
				} else {
					reply(t, out, onePage)
				}
			default:
				t.Error(req.URL.Path)
			}
		})

		_, err := invoke(t, cfg, "adopt", config.LevelAdmin, action.NewArgs())
		if (err == nil) != (site == siteID) {
			t.Errorf("site %s: %v", site, err)
		}
	}

	if changes.Load() != 1 {
		t.Errorf("%d changes", changes.Load())
	}
}
