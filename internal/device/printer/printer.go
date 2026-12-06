// Package printer describes the printer device type: printers whose SNMP agent publishes the Printer-MIB
// (RFC 3805), whatever their brand, and Sharp multifunction printers, which netbrida can also read through
// their web.
package printer

import (
	"context"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
)

// Printer families.
const (
	// PrinterMIB is the family of printers read through the standard Printer-MIB and HOST-RESOURCES-MIB.
	PrinterMIB = "printer-mib"
	// Sharp is the family of Sharp multifunction printers: Printer-MIB, or their web with a password of their own.
	Sharp = "sharp"
)

// Kind describes the printer type for the catalog; a device without family uses the Printer-MIB.
func Kind() action.Kind {
	return action.Kind{Resolve: resolve, Kind: config.KindPrinter, Families: []string{PrinterMIB, Sharp}}
}

func resolve(context.Context, *config.Config, string, *config.Device) (string, error) {
	return PrinterMIB, nil
}
