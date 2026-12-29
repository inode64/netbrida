package unifi

import (
	"cmp"
	"context"
	"fmt"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/transport/unificlient"
)

func interfaces(ctx context.Context, req *action.Request, client *unificlient.Client, dev *unificlient.Device) error {
	err := client.Details(ctx, dev)
	if err != nil {
		return err
	}

	if len(dev.Ports) == 0 {
		return fmt.Errorf("%w: no port data", action.ErrUnsupported)
	}

	ports := make([]uniform.Port, 0, len(dev.Ports))
	for _, port := range dev.Ports {
		ports = append(
			ports,
			uniform.Port{
				Name:        port.Name,
				Status:      port.State,
				Speed:       port.Speed,
				Description: port.Description,
				Connection:  "",
			},
		)
	}

	return uniform.PrintPorts(req, ports)
}

func poe(ctx context.Context, req *action.Request, client *unificlient.Client, dev *unificlient.Device) error {
	err := client.Details(ctx, dev)
	if err != nil {
		return err
	}

	rows := [][]string{{"PORT", "POE", "WATTS"}}

	for _, port := range dev.Ports {
		if port.PoE != "" || port.Watts != "" {
			rows = append(rows, []string{port.Name, port.PoE, port.Watts})
		}
	}

	if len(rows) == 1 {
		return fmt.Errorf("%w: no PoE data", action.ErrUnsupported)
	}

	return uniform.PrintTable(req, rows)
}

func radio(ctx context.Context, req *action.Request, client *unificlient.Client, dev *unificlient.Device) error {
	err := client.Details(ctx, dev)
	if err != nil {
		return err
	}

	if len(dev.Radios) == 0 {
		return fmt.Errorf("%w: no radio data", action.ErrUnsupported)
	}

	rows := [][]string{{"BAND", "CHANNEL", "WIDTH MHz", "MODE"}}
	for _, band := range dev.Radios {
		rows = append(rows, []string{band.Band, band.Channel, band.Width, band.Mode})
	}

	return uniform.PrintTable(req, rows)
}

// MayShow keeps controller-wide reads from revealing another configured device through its IP or MAC.
func MayShow(req *action.Request, mac, address string) bool {
	for _, other := range req.Config.Devices {
		if other == nil || req.Reads(other) {
			continue
		}

		host, _ := other.HostPort("")
		if host == address || (other.UniFi != nil && other.UniFi.MAC == mac) {
			return false
		}
	}

	return true
}

func clients(ctx context.Context, req *action.Request, client *unificlient.Client, dev *unificlient.Device) error {
	devices := map[string]*unificlient.Device{dev.MAC: dev}

	stations, err := client.Stations(ctx, devices)
	if err != nil {
		return err
	}

	rows := [][]string{{"MAC", "IP", "TYPE", "PORT"}}

	for _, station := range stations[dev.MAC] {
		if MayShow(req, station.MAC, station.IP) {
			rows = append(rows, []string{station.MAC, station.IP, station.Kind, station.Port})
		}
	}

	return uniform.PrintTable(req, rows)
}

func neighbors(_ context.Context, req *action.Request, _ *unificlient.Client, dev *unificlient.Device) error {
	if dev.Neighbors == nil {
		return fmt.Errorf("%w: no LLDP table", action.ErrUnsupported)
	}

	rows := [][]string{{"LOCAL PORT", "CHASSIS", "REMOTE PORT"}}

	for _, neighbor := range dev.Neighbors {
		mac, _ := config.EthernetMAC(neighbor.Chassis)
		if MayShow(req, mac, "") {
			rows = append(rows, []string{neighbor.Local, mac, neighbor.Port})
		}
	}

	return uniform.PrintTable(req, rows)
}

func statistics(ctx context.Context, req *action.Request, client *unificlient.Client, dev *unificlient.Device) error {
	err := client.Statistics(ctx, dev)
	if err != nil {
		return err
	}

	return uniform.PrintTable(
		req,
		[][]string{{"CPU %", "MEMORY %", "RX bit/s", "TX bit/s"}, {dev.CPU, dev.Memory, dev.RX, dev.TX}},
	)
}

func uplink(ctx context.Context, req *action.Request, client *unificlient.Client, dev *unificlient.Device) error {
	err := client.Details(ctx, dev)
	if err != nil {
		return err
	}

	parent, err := client.ParentMAC(ctx, dev)
	if err != nil {
		return err
	}

	if !MayShow(req, parent, "") {
		parent = ""
	}

	err = client.Statistics(ctx, dev)
	if err != nil {
		return err
	}

	req.Printf("upstream: %s", cmp.Or(parent, "-"))
	req.Printf("RX bit/s: %s", cmp.Or(dev.RX, "-"))
	req.Printf("TX bit/s: %s", cmp.Or(dev.TX, "-"))

	return nil
}
