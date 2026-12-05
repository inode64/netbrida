// Package printer describes the printer device type: printers whose SNMP agent publishes the Printer-MIB
// (RFC 3805), the only family, whatever their brand.
package printer

import (
	"context"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
)

// PrinterMIB is the family of printers read through the standard Printer-MIB and HOST-RESOURCES-MIB.
const PrinterMIB = "printer-mib"

// Kind describes the printer type for the catalog; a device without family uses the Printer-MIB.
func Kind() action.Kind {
	return action.Kind{Resolve: resolve, Kind: config.KindPrinter, Families: []string{PrinterMIB}}
}

func resolve(context.Context, *config.Config, string, *config.Device) (string, error) {
	return PrinterMIB, nil
}
