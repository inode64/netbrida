// Package catalog gathers the functions of every device type and family into one catalog, which the
// command line and the MCP server share.
package catalog

import (
	"slices"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/device/bmc"
	"github.com/inode64/netbrida/internal/device/bmc/supermicro"
	"github.com/inode64/netbrida/internal/device/camera"
	"github.com/inode64/netbrida/internal/device/nas"
	"github.com/inode64/netbrida/internal/device/nas/qnap"
	"github.com/inode64/netbrida/internal/device/nas/synology"
	"github.com/inode64/netbrida/internal/device/network"
	"github.com/inode64/netbrida/internal/device/phone"
	"github.com/inode64/netbrida/internal/device/printer"
	"github.com/inode64/netbrida/internal/device/printer/kyocera"
	"github.com/inode64/netbrida/internal/device/printer/printermib"
	"github.com/inode64/netbrida/internal/device/printer/sharp"
	"github.com/inode64/netbrida/internal/device/radio"
	"github.com/inode64/netbrida/internal/device/radio/airos"
	"github.com/inode64/netbrida/internal/device/switches"
	"github.com/inode64/netbrida/internal/device/switches/dgs1210"
	"github.com/inode64/netbrida/internal/device/switches/dgs1510"
	"github.com/inode64/netbrida/internal/device/switches/dgs2000"
	"github.com/inode64/netbrida/internal/device/switches/fsies3110"
	"github.com/inode64/netbrida/internal/device/switches/fss3900"
	"github.com/inode64/netbrida/internal/device/switches/snmpports"
	"github.com/inode64/netbrida/internal/device/switches/swos"
	"github.com/inode64/netbrida/internal/device/switches/tplinklegacy"
	"github.com/inode64/netbrida/internal/device/switches/tplinknew"
	"github.com/inode64/netbrida/internal/device/unifi"
	"github.com/inode64/netbrida/internal/device/ups"
	"github.com/inode64/netbrida/internal/device/ups/apcnmc"
	"github.com/inode64/netbrida/internal/history"
	"github.com/inode64/netbrida/internal/monitor"
)

// New builds the catalog.
func New() (*action.Catalog, error) {
	set := switches.NewSet(
		tplinklegacy.Family(), tplinknew.Family(), dgs1510.Family(), dgs1210.Family(), dgs2000.Family(),
		fss3900.Family(), fsies3110.Family(),
	)

	return action.NewCatalog(
		[]action.Kind{
			set.Kind(),
			ups.Kind(),
			bmc.Kind(),
			radio.Kind(),
			camera.Kind(),
			printer.Kind(),
			nas.Kind(),
			phone.Kind(),
			unifi.Kind(),
		},
		slices.Concat(
			set.Specs(), snmpports.Specs(), tplinklegacy.Specs(), tplinknew.Specs(), dgs1510.Specs(), dgs1210.Specs(),
			dgs2000.Specs(), fss3900.Specs(), fsies3110.Specs(), apcnmc.Specs(), supermicro.Specs(), airos.Specs(),
			camera.Specs(), printermib.Specs(), sharp.Specs(), kyocera.Specs(), synology.Specs(), qnap.Specs(),
			swos.Specs(), phone.Specs(), unifi.Specs(), network.Specs(), []*action.Spec{monitor.Spec(), history.Spec()},
		),
	)
}
