package unificlient

import (
	"cmp"
	"context"
	"encoding/json/jsontext"
	"fmt"
	"strings"
)

// WLAN contains the radio's live measurements. The site configuration also contains Wi-Fi keys.
type WLAN struct {
	Name    string         `json:"essid"`
	Radio   string         `json:"radio"`
	State   string         `json:"state"`
	Channel jsontext.Value `json:"channel"`
	Clients jsontext.Value `json:"num_sta"`
}

// ChannelAndClients keeps missing samples distinct from zero clients.
func (w *WLAN) ChannelAndClients() (string, string) { return number(w.Channel), number(w.Clients) }

type override struct {
	Profile string `json:"portconf_id"`
	Native  string `json:"native_networkconf_id"`
	Tagged  string `json:"tagged_vlan_mgmt"`
	Port    int    `json:"port_idx"`
}

type reference struct {
	ID     string         `json:"_id"` //nolint:tagliatelle // Network uses this literal key.
	Name   string         `json:"name"`
	Native string         `json:"native_networkconf_id"`
	Tagged string         `json:"tagged_vlan_mgmt"`
	VLAN   jsontext.Value `json:"vlan"`
}

// Assignment describes the explicit settings of one port, including defaults from its assigned profile.
type Assignment struct {
	Profile, Network, VLAN, Tagged string
	Port                           int
}

type references map[string]reference

func (refs references) resolve(ctx context.Context, client *Client, path, key string) (reference, error) {
	var empty reference
	if key == "" {
		return empty, nil
	}

	if len(refs) == 0 {
		records, err := readRows[reference](ctx, client, path)
		if err != nil {
			return empty, err
		}

		for _, record := range records {
			if record.ID == "" || refs[record.ID].ID != "" {
				return empty, ErrUnexpected
			}

			refs[record.ID] = record
		}
	}

	record, ok := refs[key]
	if !ok {
		return empty, fmt.Errorf("%w: port reference missing in %s", ErrUnexpected, path)
	}

	return record, nil
}

// Assignments resolves only references from the requested device, never listing unrelated site networks.
func (c *Client) Assignments(ctx context.Context, dev *Device) ([]Assignment, error) {
	profiles := references{}
	networks := references{}

	result := make([]Assignment, 0, len(dev.overrides))
	for _, port := range dev.overrides {
		profile, err := profiles.resolve(ctx, c, "/rest/portconf", port.Profile)
		if err != nil {
			return nil, err
		}

		native := cmp.Or(port.Native, profile.Native)

		network, err := networks.resolve(ctx, c, "/rest/networkconf", native)
		if err != nil {
			return nil, err
		}

		result = append(result, Assignment{
			Port:    port.Port,
			Profile: strings.Join(strings.Fields(profile.Name), " "),
			Network: strings.Join(strings.Fields(network.Name), " "),
			VLAN:    number(network.VLAN),
			Tagged:  cmp.Or(port.Tagged, profile.Tagged),
		})
	}

	return result, nil
}
