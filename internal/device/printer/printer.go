// Package printer describes the printer device type: printers whose SNMP agent publishes the Printer-MIB
// (RFC 3805), whatever their brand, plus web management for Sharp and Kyocera multifunction printers.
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
	// Kyocera uses Printer-MIB for status and Command Center RX for the address book.
	Kyocera = "kyocera"
)

// Kind describes the printer type for the catalog; a device without family uses the Printer-MIB.
func Kind() action.Kind {
	return action.Kind{Resolve: resolve, Kind: config.KindPrinter, Families: []string{PrinterMIB, Sharp, Kyocera}}
}

func resolve(context.Context, *config.Config, string, *config.Device) (string, error) {
	return PrinterMIB, nil
}
