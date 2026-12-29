package unifi

import (
	"context"
	"fmt"
	"strconv"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/transport/unificlient"
)

func ssids(_ context.Context, req *action.Request, _ *unificlient.Client, dev *unificlient.Device) error {
	if len(dev.WLANs) == 0 {
		return fmt.Errorf("%w: no local access point SSID data", action.ErrUnsupported)
	}

	rows := [][]string{{"SSID", "RADIO", "CHANNEL", "STATE", "CLIENTS"}}

	for _, wlan := range dev.WLANs {
		channel, clients := wlan.ChannelAndClients()
		rows = append(rows, []string{strconv.Quote(wlan.Name), wlan.Radio, channel, wlan.State, clients})
	}

	return uniform.PrintTable(req, rows)
}

func profiles(ctx context.Context, req *action.Request, client *unificlient.Client, dev *unificlient.Device) error {
	ports, err := client.Assignments(ctx, dev)
	if err != nil {
		return err
	}

	if len(ports) == 0 {
		return fmt.Errorf("%w: no explicit local port settings", action.ErrUnsupported)
	}

	rows := [][]string{{"PORT INDEX", "PROFILE", "NATIVE NETWORK", "VLAN", "TAGGED POLICY"}}
	for _, port := range ports {
		rows = append(rows, []string{strconv.Itoa(port.Port), port.Profile, port.Network, port.VLAN, port.Tagged})
	}

	return uniform.PrintTable(req, rows)
}
