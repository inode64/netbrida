package unificlient

import (
	"cmp"
	"context"
	"encoding/json/jsontext"
	"fmt"
	"strconv"
	"strings"

	"github.com/filipowm/go-unifi/v2/unifi/official"

	"github.com/inode64/netbrida/internal/config"
)

const disabled = "disabled"

// Port describes an interface. Empty PoE means the controller reported no PoE capability.
type Port struct {
	Name, State, Speed, Description, PoE, Watts string
	Index                                       int
}

// Radio reports the operating channel where available.
type Radio struct{ Band, Channel, Width, Mode string }

// Neighbor is an LLDP record for a local port.
type Neighbor struct {
	Local   string `json:"local_port_name"`
	Chassis string `json:"chassis_id"`
	Port    string `json:"port_id"`
}

// Measurements are strings so absent samples remain distinct from zeroes.
type Measurements struct {
	Uptime              *int64
	CPU, Memory, RX, TX string
}

type localPort struct {
	Up      *bool          `json:"up"`
	Enabled *bool          `json:"enable"`
	Active  *bool          `json:"poe_good"`
	PoE     *bool          `json:"poe_enable"`
	Name    string         `json:"name"`
	Mode    string         `json:"poe_mode"`
	Power   jsontext.Value `json:"poe_power"`
	Index   int            `json:"port_idx"`
	Speed   int            `json:"speed"`
}

type localRadio struct {
	Radio   string         `json:"radio"`
	Mode    string         `json:"tx_power_mode"`
	Channel jsontext.Value `json:"channel"`
	Width   jsontext.Value `json:"ht"`
}

type localDevice struct {
	Locating *bool  `json:"locating"`
	ID       string `json:"_id"` //nolint:tagliatelle // Network uses this literal key.
	State    *int   `json:"state"`
	Uptime   *int64 `json:"uptime"`
	MAC      string `json:"mac"`
	IP       string `json:"ip"`
	Name     string `json:"name"`
	Model    string `json:"model"`
	Serial   string `json:"serial"`
	Version  string `json:"version"`
	Uplink   struct {
		RX     *float64 `json:"rx_bytes-r"` //nolint:tagliatelle // Network uses this literal key.
		TX     *float64 `json:"tx_bytes-r"` //nolint:tagliatelle // Network uses this literal key.
		Up     *bool    `json:"up"`
		Name   string   `json:"name"`
		Parent string   `json:"uplink_mac"`
		Speed  int      `json:"speed"`
	} `json:"uplink"`
	Stats struct {
		CPU    jsontext.Value `json:"cpu"`
		Memory jsontext.Value `json:"mem"`
	} `json:"system-stats"` //nolint:tagliatelle // Network uses this literal key.
	WLANs     []WLAN       `json:"vap_table"`
	Overrides []override   `json:"port_overrides"`
	Ports     []localPort  `json:"port_table"`
	Radios    []localRadio `json:"radio_table"`
	Operating []localRadio `json:"radio_table_stats"`
	LLDP      []Neighbor   `json:"lldp_table"`
	Upgrade   bool         `json:"upgradable"`
	Adopted   bool         `json:"adopted"`
}

func (d *localDevice) fill(dev *Device) {
	dev.Neighbors = d.LLDP
	dev.Parent, _ = config.EthernetMAC(d.Uplink.Parent)
	dev.CPU = number(d.Stats.CPU)
	dev.Memory = number(d.Stats.Memory)
	dev.RX = bits(d.Uplink.RX)

	dev.TX = bits(d.Uplink.TX)
	for i := range d.Ports {
		dev.Ports = append(dev.Ports, d.Ports[i].port())
	}

	if len(d.Ports) == 0 && d.Uplink.Name != "" {
		link := localPort{
			Name:    d.Uplink.Name,
			Up:      d.Uplink.Up,
			Speed:   d.Uplink.Speed,
			Index:   0,
			Enabled: nil,
			Active:  nil, PoE: nil,
			Power: nil,
			Mode:  "",
		}
		dev.Ports = append(dev.Ports, link.port())
	}

	for _, radio := range d.Radios {
		channel := number(radio.Channel)
		for _, active := range d.Operating {
			if active.Radio == radio.Radio {
				channel = cmp.Or(number(active.Channel), channel)
			}
		}

		dev.Radios = append(
			dev.Radios,
			Radio{Band: radio.Radio, Channel: channel, Width: number(radio.Width), Mode: radio.Mode},
		)
	}
}

// Network returns both JSON numbers and quoted numbers, and "auto" on some APs.
func number(value jsontext.Value) string {
	data := strings.Trim(string(value), "\"")

	_, err := strconv.ParseFloat(data, 64)
	if err != nil && data != "auto" {
		return ""
	}

	return data
}

func bits(rate *float64) string {
	if rate == nil {
		return ""
	}

	const bitsPerByte = 8

	return strconv.FormatFloat(*rate*bitsPerByte, 'f', 0, 64)
}

func (p *localPort) port() Port {
	state := "unknown"

	switch {
	case p.Enabled != nil && !*p.Enabled:
		state = disabled
	case p.Up != nil && *p.Up:
		state = "up"
	case p.Up != nil:
		state = "down"
	}

	poe := p.Mode
	if p.PoE != nil {
		poe = "enabled"
		if !*p.PoE {
			poe = disabled
		}
	}

	if p.Active != nil && *p.Active {
		poe = "UP"
	} else if p.Active != nil {
		poe = "DOWN"
	}

	name := p.Name
	if p.Index > 0 {
		name = strconv.Itoa(p.Index)
	}

	return Port{
		Name:        name,
		State:       state,
		Speed:       speed(p.Speed),
		Description: p.Name,
		PoE:         poe,
		Watts:       number(p.Power),
		Index:       p.Index,
	}
}

func speed(mbps int) string {
	if mbps <= 0 {
		return ""
	}

	return strconv.Itoa(mbps) + "M"
}

// Details verifies both identifiers before using port or radio data.
func (c *Client) Details(ctx context.Context, dev *Device) error {
	if c.api == nil {
		return nil
	}

	item, err := c.api.Devices().GetAdopted(ctx, c.site, dev.id)
	if err != nil {
		return fmt.Errorf("UniFi device details: %w", err)
	}

	mac, _ := config.EthernetMAC(item.MacAddress)
	if item.Id != dev.id || dev.MAC != mac {
		return ErrUnexpected
	}

	dev.Ports = nil
	dev.Radios = nil

	if ports := item.Interfaces.Ports; ports != nil {
		for _, port := range *ports {
			dev.Ports = append(dev.Ports, officialPort(port))
		}
	}

	if radios := item.Interfaces.Radios; radios != nil {
		for _, radio := range *radios {
			dev.Radios = append(dev.Radios, Radio{
				Band:    fmt.Sprint(radio.FrequencyGHz) + " GHz",
				Channel: value(radio.Channel),
				Width:   strconv.Itoa(int(radio.ChannelWidthMHz)),
				Mode:    string(radio.WlanStandard),
			})
		}
	}

	if item.Uplink != nil {
		dev.parentID = item.Uplink.DeviceId
	}

	return nil
}

func officialPort(port official.PortOverview) Port {
	result := Port{
		Name:        strconv.Itoa(int(port.Idx)),
		Index:       int(port.Idx),
		State:       strings.ToLower(string(port.State)),
		Description: string(port.Connector),
		Speed:       "",
		PoE:         "",
		Watts:       "",
	}
	if port.SpeedMbps != nil {
		result.Speed = speed(int(*port.SpeedMbps))
	}

	if port.Poe != nil {
		result.PoE = string(port.Poe.State)
		if !port.Poe.Enabled {
			result.PoE = disabled
		}
	}

	return result
}

func value[T any](sample *T) string {
	if sample == nil {
		return ""
	}

	return fmt.Sprint(*sample)
}
