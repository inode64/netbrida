// Package bmc describes the BMC device type: Supermicro server management controllers, the only family.
package bmc

import (
	"context"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
)

// Supermicro is the family of Supermicro BMCs (X10 and X11 boards).
const Supermicro = "supermicro"

// Kind describes the BMC type for the catalog; a device without family is a Supermicro BMC.
func Kind() action.Kind {
	return action.Kind{Resolve: resolve, Kind: config.KindBMC, Families: []string{Supermicro}}
}

func resolve(context.Context, *config.Config, string, *config.Device) (string, error) {
	return Supermicro, nil
}
