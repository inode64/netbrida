// Package nas describes the NAS device type: Synology and QNAP storage, each read through the SNMP MIB of
// its maker, which is where they publish the state of their disks and volumes.
package nas

import (
	"context"
	"errors"
	"fmt"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
)

// NAS families.
const (
	Synology = "synology"
	QNAP     = "qnap"
)

// ErrFamily reports a NAS whose configuration does not say who made it.
var ErrFamily = errors.New("a nas needs its family in the configuration")

// Kind describes the NAS type for the catalog.
func Kind() action.Kind {
	return action.Kind{Resolve: resolve, Kind: config.KindNAS, Families: []string{Synology, QNAP}}
}

// resolve refuses to guess: both makers run Linux with a net-snmp agent, so neither the web nor sysDescr
// tells them apart reliably.
func resolve(context.Context, *config.Config, string, *config.Device) (string, error) {
	return "", fmt.Errorf("%w: %s or %s", ErrFamily, Synology, QNAP)
}
