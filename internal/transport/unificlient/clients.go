package unificlient

import (
	"cmp"
	"context"

	"github.com/filipowm/go-unifi/v2/unifi/official"

	"github.com/inode64/netbrida/internal/config"
)

// Station is a client whose direct uplink the controller identified.
type Station struct {
	MAC, IP, Kind, Port string
}

type localStation struct {
	Port    *int   `json:"sw_port"`
	MAC     string `json:"mac"`
	IP      string `json:"ip"`
	AP      string `json:"ap_mac"`
	Switch  string `json:"sw_mac"`
	Gateway string `json:"gw_mac"`
	Wired   bool   `json:"is_wired"`
}

// Stations groups clients by the MAC of the uplink, never by the site alone.
func (c *Client) Stations(ctx context.Context, devices map[string]*Device) (map[string][]Station, error) {
	result := map[string][]Station{}

	if c.api == nil {
		return c.localStations(ctx, devices)
	}

	parents := map[[16]byte]string{}
	for mac, dev := range devices {
		parents[dev.id] = mac
	}

	err := sitePages(ctx, c.api.Clients().ListConnectedPage, c.site, func(item official.ClientOverview) error {
		parent, station, err := connected(item)
		if err != nil {
			return err
		}

		if key, ok := parents[parent]; ok {
			result[key] = append(result[key], station)
		}

		return nil
	})
	if err != nil {
		return nil, err
	}

	return result, nil
}

func connected(item official.ClientOverview) ([16]byte, Station, error) {
	var parent [16]byte

	station := Station{Kind: item.Type, IP: text(item.IpAddress), MAC: "", Port: ""}
	switch item.Type {
	case "WIRED":
		client, err := item.AsWiredClientOverview()
		if err != nil {
			return parent, station, ErrUnexpected
		}

		if client.UplinkDeviceId != nil {
			parent = *client.UplinkDeviceId
		}

		station.MAC = text(client.MacAddress)
	case "WIRELESS":
		client, err := item.AsWirelessClientOverview()
		if err != nil {
			return parent, station, ErrUnexpected
		}

		if client.UplinkDeviceId != nil {
			parent = *client.UplinkDeviceId
		}

		station.MAC = text(client.MacAddress)
	}

	if station.MAC != "" {
		mac, ok := config.EthernetMAC(station.MAC)
		if !ok {
			return parent, station, ErrUnexpected
		}

		station.MAC = mac
	}

	return parent, station, nil
}

// ParentMAC resolves a device UUID only within its controller site.
func (c *Client) ParentMAC(ctx context.Context, dev *Device) (string, error) {
	if dev.parentID == [16]byte{} {
		return dev.Parent, nil
	}

	devices, err := c.Devices(ctx)
	if err != nil {
		return "", err
	}

	for mac, candidate := range devices {
		if candidate.id == dev.parentID {
			return mac, nil
		}
	}

	return "", nil
}

func (c *Client) localStations(ctx context.Context, devices map[string]*Device) (map[string][]Station, error) {
	result := map[string][]Station{}

	rows, err := readRows[localStation](ctx, c, "/stat/sta")
	if err != nil {
		return nil, err
	}

	for _, row := range rows {
		parent, kind := row.AP, "WIRELESS"
		if row.Wired {
			parent, kind = cmp.Or(row.Switch, row.Gateway), "WIRED"
		}

		key, ok := config.EthernetMAC(parent)
		if !ok || devices[key] == nil {
			continue
		}

		mac, valid := config.EthernetMAC(row.MAC)
		if !valid {
			return nil, ErrUnexpected
		}

		result[key] = append(result[key], Station{MAC: mac, IP: row.IP, Kind: kind, Port: value(row.Port)})
	}

	return result, nil
}
