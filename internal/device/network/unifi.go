package network

import (
	"context"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strings"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/unifi"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/transport/unificlient"
)

const discoverUniFi = "unifi-discover"

type managed struct {
	err      error
	dev      *unificlient.Device
	stations []unificlient.Station
}

// uniFiReadings groups only the devices selected by fleetMembers. Each site is
// read once, including when several of its devices fail to answer.
func uniFiReadings(ctx context.Context, req *action.Request, members []member, operation string) map[string]managed {
	groups := map[string][]member{}

	for _, item := range members {
		if item.device.Type == config.KindUniFi {
			key := item.device.UniFi.Controller
			groups[key] = append(groups[key], item)
		}
	}

	results := map[string]managed{}

	for _, key := range slices.Sorted(maps.Keys(groups)) {
		group := groups[key]

		err := readSite(ctx, req, req.Config.UniFi[key], group, operation, results)
		if err != nil {
			for _, item := range group {
				results[item.name] = managed{err: err, dev: nil, stations: nil}
			}
		}
	}

	return results
}

func readSite(
	ctx context.Context,
	req *action.Request,
	controller *config.Controller,
	group []member,
	operation string,
	results map[string]managed,
) error {
	client, err := unificlient.Open(ctx, controller, req.Masker)
	if err != nil {
		return err
	}

	if operation == uniform.Check {
		_, err = client.Version(ctx)
	}

	if err != nil {
		return action.Logout(ctx, err, client.Close)
	}

	devices, err := client.Devices(ctx)
	if err != nil {
		return action.Logout(ctx, err, client.Close)
	}

	var stations map[string][]unificlient.Station
	if operation == "locate" {
		stations, err = client.Stations(ctx, devices)
	}

	for _, item := range group {
		mac := item.device.UniFi.MAC

		result := managed{dev: devices[mac], err: nil, stations: stations[mac]}
		if result.dev == nil {
			result.err = unificlient.ErrMissing
		}

		results[item.name] = result
	}

	return action.Logout(ctx, err, client.Close)
}

func selectedCommunity(req *action.Request, members []member) (string, error) {
	for _, item := range members {
		if item.device.Type != config.KindUniFi {
			return req.SNMPCommunity()
		}
	}

	return "", nil
}

func (m managed) problem() string {
	if m.err != nil {
		return m.err.Error()
	}

	if m.dev != nil {
		return "unknown UniFi state"
	}

	return unificlient.ErrMissing.Error()
}

func (m managed) summary(family string) summary {
	result := summary{
		family:    family,
		state:     "unknown",
		uptime:    "-",
		detail:    "",
		portsDown: 0,
		alarm:     false,
		down:      false,
		unread:    false,
	}
	if m.err != nil || m.dev == nil {
		result.unread = true
		result.detail = m.problem()

		return result
	}

	result.state = m.dev.State
	result.detail = strings.TrimSpace(m.dev.Model + " " + m.dev.Firmware)
	result.down = unavailable(m.dev.State)

	result.unread = m.dev.State == "UNKNOWN"
	if m.dev.Uptime != nil {
		result.uptime = uniform.Duration(*m.dev.Uptime)
	}

	return result
}

func unavailable(state string) bool {
	return slices.Contains([]string{"OFFLINE", "ISOLATED", "CONNECTION_INTERRUPTED", "ADOPTION_ERROR"}, state)
}

func (m managed) identity() identity {
	result := identity{
		Name:     "",
		Model:    "",
		Serial:   "",
		Firmware: "",
		Type:     string(config.KindUniFi),
		Backup:   "",
		Error:    "",
	}
	if m.err != nil || m.dev == nil {
		result.Error = m.problem()

		return result
	}

	result.Model, result.Serial, result.Firmware = m.dev.Model, m.dev.Serial, m.dev.Firmware

	return result
}

func (m managed) verdict(family string) verdict {
	result := verdict{family: family, web: stateOK, console: "-", snmp: "-", failures: nil}
	if m.err != nil || m.dev == nil {
		result.web = checkFailed
		result.failures = []string{"controller: " + m.problem()}
	}

	return result
}

func locateManaged(ctx context.Context, req *action.Request, members []member, query string, addr netip.Addr) error {
	readings := uniFiReadings(ctx, req, members, "locate")
	rows := [][]string{{"UNIFI", headMAC, "IP", headType, "CLIENT PORT"}}
	failed := 0

	for _, item := range members {
		reading, ok := readings[item.name]
		if !ok {
			continue
		}

		if reading.err != nil {
			req.Printf("%s: %v", item.name, reading.err)

			failed++

			continue
		}

		rows = reading.appendClients(req, rows, item.name, query, addr)
	}

	if len(readings) > 0 {
		err := uniform.PrintTable(req, rows)
		if err != nil {
			return err
		}
	}

	return undone("locate", failed, len(readings))
}

func (m managed) appendClients(
	req *action.Request,
	rows [][]string,
	name, query string,
	addr netip.Addr,
) [][]string {
	for _, station := range m.stations {
		if addr.IsValid() && station.IP != addr.String() {
			continue
		}

		if strings.Contains(strings.ReplaceAll(station.MAC, ":", ""), query) &&
			unifi.MayShow(req, station.MAC, station.IP) {
			rows = append(rows, []string{name, station.MAC, station.IP, station.Kind, station.Port})
		}
	}

	return rows
}

func discoverySpec() *action.Spec {
	result := spec(discoverUniFi, "List the adopted devices of one UniFi site, including those not yet configured. "+
		"Requires admin on the network and every configured device on that connection.", discoverSite,
		param("controller", action.String, true, "Name under unifi in the configuration."), jsonParam())
	result.Level = config.LevelAdmin

	return result
}

func discoverSite(ctx context.Context, req *action.Request) error {
	name := req.Args.String("controller")

	controller := req.Config.UniFi[name]
	if controller == nil {
		return fmt.Errorf("%w: unknown UniFi connection", action.ErrArguments)
	}

	for _, device := range req.Config.Devices {
		if device != nil && device.UniFi != nil && device.UniFi.Controller == name &&
			!req.Allows(device, config.LevelAdmin) {
			return action.ErrDenied
		}
	}

	client, err := unificlient.Open(ctx, controller, req.Masker)
	if err != nil {
		return err
	}

	devices, err := client.Devices(ctx)

	err = action.Logout(ctx, err, client.Close)
	if err != nil {
		return err
	}

	rows := [][]string{{"MAC", "IP", "MODEL", "FIRMWARE", "STATE"}}

	found := make([]map[string]string, 0, len(devices))
	for _, mac := range slices.Sorted(maps.Keys(devices)) {
		dev := devices[mac]
		if dev == nil || !unifi.MayShow(req, mac, dev.IP) {
			continue
		}

		rows = append(rows, []string{mac, dev.IP, dev.Model, dev.Firmware, dev.State})
		found = append(
			found,
			map[string]string{
				"mac":      mac,
				"ip":       dev.IP,
				"model":    dev.Model,
				"firmware": dev.Firmware,
				"state":    dev.State,
			},
		)
	}

	return printReport(req, map[string]any{paramDevices: found}, rows)
}
