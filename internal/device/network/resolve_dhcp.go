package network

import (
	"fmt"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/leases"
)

const (
	paramDHCPType = "dhcp_type"
	paramDHCPDB   = "dhcp_db"
)

func resolveDHCPConfig(req *action.Request) (config.DHCP, error) {
	settings := req.Config.Global.DHCP
	if req.Args.Has(paramDHCPType) {
		settings.Type = req.Args.String(paramDHCPType)
		// A type override must not reinterpret a database configured for another format.
		if settings.Type != req.Config.Global.DHCP.Type {
			settings.DB = ""
		}
	}

	if req.Args.Has(paramDHCPDB) {
		settings.DB = req.Args.String(paramDHCPDB)
	}

	err := settings.Validate()
	if err != nil {
		return settings, fmt.Errorf("%w: %w", action.ErrArguments, err)
	}

	return settings, nil
}

func readDHCP(
	settings config.DHCP,
	defaults []config.DHCP,
	now time.Time,
	notes *noter,
) ([]resolvedAddress, []leases.Source) {
	entries, sources, err := leases.Read(settings, defaults, now)
	if err != nil {
		notes.notef("%v", err)
	}

	found := make([]resolvedAddress, 0, len(entries))
	for _, entry := range entries {
		var match resolvedAddress

		match.IP, match.MAC, match.Source, match.Database = entry.IP, entry.MAC, entry.Source, entry.Database
		match.Hostname, match.Status = entry.Hostname, entry.Status
		match.LastSeen, match.Started, match.Expires = entry.LastSeen, entry.Started, entry.Expires
		found = append(found, match)
	}

	return found, sources
}
