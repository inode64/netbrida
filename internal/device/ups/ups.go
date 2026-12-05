// Package ups describes the UPS device type: network management cards of APC UPSs, the only family.
package ups

import (
	"context"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
)

// APCNMC is the family of APC network management cards (NMC2 and NMC3).
const APCNMC = "apc-nmc"

// Kind describes the UPS type for the catalog; a device without family is an APC card.
func Kind() action.Kind {
	return action.Kind{Resolve: resolve, Kind: config.KindUPS, Families: []string{APCNMC}}
}

func resolve(context.Context, *config.Config, string, *config.Device) (string, error) {
	return APCNMC, nil
}
