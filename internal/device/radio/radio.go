// Package radio describes the radio device type: Ubiquiti airOS radio links, the only family.
package radio

import (
	"context"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
)

// AirOS is the family of Ubiquiti radios running airOS.
const AirOS = "airos"

// Kind describes the radio type for the catalog; a device without family runs airOS.
func Kind() action.Kind {
	return action.Kind{Resolve: resolve, Kind: config.KindRadio, Families: []string{AirOS}}
}

func resolve(context.Context, *config.Config, string, *config.Device) (string, error) {
	return AirOS, nil
}
