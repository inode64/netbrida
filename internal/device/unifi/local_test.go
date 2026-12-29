package unifi_test

import (
	"encoding/json/jsontext"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/transport/unificlient"
)

const (
	loginPath      = "/api/login"
	logoutPath     = "/api/logout"
	objectID       = "0123456789abcdef01234567"
	controllerPath = "/api/s/default"
	localCommand   = controllerPath + "/cmd/devmgr"
	localDevice    = controllerPath + "/stat/device"
	displayName    = "Room 1"
)

type localChange struct {
	before, after, method, path, body string
	changes                           atomic.Int32
}

func (c *localChange) controller(t *testing.T) *config.Config {
	t.Helper()

	return fixture(t, true, func(out http.ResponseWriter, req *http.Request) {
		switch req.URL.Path {
		case loginPath, logoutPath:
			reply(t, out, localOK)
		case localDevice:
			fields := c.before
			if c.changes.Load() > 0 {
				fields = c.after
			}

			reply(t, out, `{"meta":{"rc":"ok"},"data":[{"_id":"`+objectID+`","adopted":true,
 "state":1,"mac":"`+apMAC+`",`+fields+`}]}`)
		case c.path:
			data, err := io.ReadAll(req.Body)

			value := jsontext.Value(data)
			if err != nil || req.Method != c.method || value.Canonicalize() != nil || string(value) != c.body {
				t.Errorf("%s %q %v", req.Method, data, err)
			}

			c.changes.Add(1)
			reply(t, out, localOK)
		default:
			t.Errorf("unexpected path %s", req.URL.Path)
		}
	})
}

func TestNameRequiresConfirmationFromTheController(t *testing.T) {
	t.Parallel()

	args := action.NewArgs()
	args.Set("name", displayName)

	for _, changed := range []bool{false, true} {
		change := &localChange{
			before: `"name":"Old"`, after: `"name":"Old"`, method: http.MethodPut,
			path: controllerPath + "/rest/device/" + objectID, body: `{"name":"Room 1"}`, changes: atomic.Int32{},
		}
		if changed {
			change.after = `"name":"Room 1"`
		}

		got, err := invoke(t, change.controller(t), "name", config.LevelWrite, args)
		if change.changes.Load() != 1 || changed && (err != nil || !strings.Contains(got, "verified")) ||
			!changed && !errors.Is(err, unificlient.ErrUnexpected) {
			t.Errorf("name: %q, %v", got, err)
		}
	}
}

func TestLocateState(t *testing.T) {
	t.Parallel()

	for state, cmd := range map[string]string{"on": "set-locate", "off": "unset-locate"} {
		change := &localChange{
			before: `"locating":false`, after: `"locating":true`, method: http.MethodPost,
			path: localCommand, body: `{"cmd":"` + cmd + `","mac":"` + apMAC + `"}`, changes: atomic.Int32{},
		}
		if state == "off" {
			change.before, change.after = change.after, change.before
		}

		args := action.NewArgs()
		args.Set("state", state)

		cfg := change.controller(t)
		for _, want := range []string{"verified", "unchanged"} {
			got, err := invoke(t, cfg, "locate", config.LevelWrite, args)
			if err != nil || change.changes.Load() != 1 || !strings.Contains(got, want) {
				t.Errorf("locate: %q, %v", got, err)
			}
		}
	}
}

func TestLocalOnlySettingsAreCheckedBeforeConnecting(t *testing.T) {
	t.Parallel()
	cfg := fixture(t, false, func(http.ResponseWriter, *http.Request) { t.Error("unexpected login") })
	args := action.NewArgs()
	args.Set("state", "toggle")

	_, err := invoke(t, cfg, "locate", config.LevelWrite, args)
	if !errors.Is(err, action.ErrArguments) {
		t.Error(err)
	}

	args = action.NewArgs()
	for _, value := range []string{"newline\nvalue", " name", displayName} {
		args.Set("name", value)

		want := action.ErrArguments
		if value == displayName {
			want = action.ErrUnsupported
		}

		_, err = invoke(t, cfg, "name", config.LevelWrite, args)
		if !errors.Is(err, want) {
			t.Error(err)
		}
	}
}

func TestOnlyUpgradeFromTheRequestedVersion(t *testing.T) {
	t.Parallel()

	change := &localChange{
		before:  `"version":"7.1","upgradable":true`,
		after:   `"version":"7.2","upgradable":false`,
		method:  http.MethodPost,
		path:    localCommand,
		body:    `{"cmd":"upgrade","mac":"` + apMAC + `"}`,
		changes: atomic.Int32{},
	}
	cfg := change.controller(t)
	args := action.NewArgs()
	args.Set("from", "7.0")

	_, err := invoke(t, cfg, "firmware", config.LevelAdmin, args)
	if !errors.Is(err, action.ErrArguments) || change.changes.Load() != 0 {
		t.Errorf("stale: %v", err)
	}

	args.Set("from", "7.1")

	_, err = invoke(t, cfg, "firmware", config.LevelWrite, args)
	if !errors.Is(err, action.ErrDenied) || change.changes.Load() != 0 {
		t.Errorf("permissions: %v", err)
	}

	got, err := invoke(t, cfg, "firmware", config.LevelAdmin, args)
	if err != nil || !strings.Contains(got, "verified") || change.changes.Load() != 1 {
		t.Errorf("%q, %v", got, err)
	}

	args.Set("from", "7.2")

	_, err = invoke(t, cfg, "firmware", config.LevelAdmin, args)
	if !errors.Is(err, action.ErrUnsupported) || change.changes.Load() != 1 {
		t.Errorf("current: %v", err)
	}
}

func TestOnlyAssignedPortProfilesAndNativeNetworksAreShown(t *testing.T) {
	t.Parallel()

	var profileReads, networkReads atomic.Int32

	cfg := fixture(t, true, func(out http.ResponseWriter, req *http.Request) {
		switch req.URL.Path {
		case loginPath, logoutPath:
			reply(t, out, localOK)
		case localDevice:
			reply(t, out, `{"meta":{"rc":"ok"},"data":[{"adopted":true,"mac":"`+apMAC+`","port_overrides":[
 {"port_idx":1,"portconf_id":"a"},{"port_idx":2,"portconf_id":"a","native_networkconf_id":"b"}]}]}`)
		case controllerPath + "/rest/portconf":
			profileReads.Add(1)
			reply(t, out, `{"meta":{"rc":"ok"},"data":[{"_id":"a","name":"Access","native_networkconf_id":"c",
 "tagged_vlan_mgmt":"block_all"},{"_id":"e","name":"Other profile"}]}`)
		case controllerPath + "/rest/networkconf":
			networkReads.Add(1)
			reply(
				t,
				out,
				`{"meta":{"rc":"ok"},"data":[{"_id":"c","name":"Office","vlan":42,"x_passphrase":"private-value"},
 {"_id":"b","name":"Lab","vlan":"37"},{"_id":"d","name":"Other network"}]}`,
			)
		default:
			t.Error(req.URL.Path)
		}
	})

	dev, err := cfg.Device("ap1")
	if err != nil {
		t.Fatal(err)
	}

	dev.Family = "switch"

	got, err := invoke(t, cfg, "port-profiles", config.LevelRead, action.NewArgs())
	if err != nil || profileReads.Load() != 1 || networkReads.Load() != 1 || strings.Contains(got, "Other") ||
		strings.Contains(got, "private-value") {
		t.Errorf("profiles: %q, %v", got, err)
	}

	for _, want := range []string{"Access", "Office", "42", "Lab", "37", "block_all"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %s in %q", want, got)
		}
	}
}
