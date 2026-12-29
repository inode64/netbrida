package unifi_test

import (
	"bytes"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/catalog"
	"github.com/inode64/netbrida/internal/config"
)

const (
	clientIP    = "192.0.2.3"
	hiddenMAC   = "00:00:5e:00:53:04"
	findDevices = "unifi-discover"
)

func networkRun(t *testing.T, cfg *config.Config, function string, args action.Args) (string, error) {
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
			Access:   cfg.Access,
			Progress: nil,
			Out:      &out,
			Args:     args,
			Device:   "",
			Function: function,
			Limit:    config.LevelAdmin,
		},
	)

	return out.String(), err
}

func restrictSecond(t *testing.T, cfg *config.Config) *config.Device {
	t.Helper()

	admin, none := config.LevelAdmin, config.LevelNone
	cfg.Global.MCP.Access = &admin

	first := cfg.Devices["ap1"]
	if first == nil {
		t.Fatal("missing AP fixture")
	}

	hidden := *first
	hidden.MCP.Access = &none
	hidden.Address = "192.0.2.4"
	hidden.UniFi = &config.UniFiDevice{Controller: "primary", MAC: hiddenMAC}
	cfg.Devices["hidden"] = &hidden

	return &hidden
}

func TestNetworkFiltersDevicesAndAttachedClients(t *testing.T) {
	t.Parallel()

	other := strings.NewReplacer(apMAC, hiddenMAC, deviceID, siteID, "U7", "private-model").Replace(deviceRow)
	cfg := official(t, map[string]string{
		devices:          `{"count":2,"totalCount":2,"data":[` + deviceRow + "," + other + "]}",
		prefix + "/info": `{"applicationVersion":"10.6"}`,
		prefix + "/sites/" + siteID + "/clients": `{"totalCount":2,"count":2,"data":[
 {"type":"WIRELESS","uplinkDeviceId":"` + deviceID + `","macAddress":"00:00:5e:00:53:03","ipAddress":"192.0.2.3"},
 {"type":"WIRED","uplinkDeviceId":"` + deviceID + `","macAddress":"` + hiddenMAC + `","ipAddress":"192.0.2.4"}]}`,
	})
	restrictSecond(t, cfg)

	for function, want := range map[string]string{
		"fleet": "ONLINE", "inventory": "U7", "check": "ap1", "locate": clientIP,
	} {
		args := action.NewArgs()
		if function != "locate" {
			args.Set("json", true)
		}

		got, err := networkRun(t, cfg, function, args)
		if err != nil || !strings.Contains(got, want) || strings.Contains(got, "hidden") ||
			strings.Contains(got, "private-model") ||
			strings.Contains(got, hiddenMAC) {
			t.Errorf("%s: %q, %v", function, got, err)
		}
	}

	args := action.NewArgs()
	args.Set("controller", "primary")

	_, err := networkRun(t, cfg, findDevices, args)
	if !errors.Is(err, action.ErrDenied) {
		t.Errorf("discovery: %v", err)
	}

	delete(cfg.Devices, "hidden")

	got, err := networkRun(t, cfg, findDevices, args)
	if err != nil || !strings.Contains(got, hiddenMAC) {
		t.Errorf("discovery: %q, %v", got, err)
	}
}

func TestSharedInventoryAndMissingDevice(t *testing.T) {
	t.Parallel()

	var reads atomic.Int32

	cfg := fixture(t, false, func(out http.ResponseWriter, req *http.Request) {
		switch req.URL.Path {
		case prefix + "/sites":
			reply(t, out, sitePage)
		case devices:
			reads.Add(1)
			reply(t, out, onePage)
		default:
			t.Errorf("unexpected %s", req.URL.Path)
		}
	})
	restrictSecond(t, cfg).MCP.Access = nil
	args := action.NewArgs()
	args.Set("json", true)

	got, err := networkRun(t, cfg, "fleet", args)
	if err != nil || reads.Load() != 1 || !strings.Contains(got, "unknown") || !strings.Contains(got, "ONLINE") {
		t.Errorf("%d reads, %q, %v", reads.Load(), got, err)
	}
}
