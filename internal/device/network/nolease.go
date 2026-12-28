package network

import (
	"net/netip"
	"slices"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/leases"
)

// leaseCheck is what no-lease checks the addresses of global.lan.dhcp_ranges with: the hosts that may use
// them without a lease, the MAC addresses any lease of the database gave each address and the lease each one
// has now. One without ranges checks nothing.
type leaseCheck struct {
	leased  map[netip.Addr][]string
	current map[netip.Addr]leases.Lease
	ranges  []config.AddressRange
	exempt  config.Allowed
	// unread is set when the leases should be there and were not read.
	unread bool
}

// leaseCheck reads the leases of the DHCP server of this host when global.lan.dhcp_ranges is set. Without a
// database it can read whole it notes why and checks nothing: a lease it did not read would make a host that
// has one look like a fixed address.
func (f *functions) leaseCheck(req *action.Request, notes *noter) (*leaseCheck, error) {
	lan := &req.Config.Global.LAN
	none := &leaseCheck{
		exempt: config.Allowed{MACs: nil, Prefixes: nil, Set: false}, leased: map[netip.Addr][]string{},
		current: map[netip.Addr]leases.Lease{}, ranges: nil, unread: false,
	}

	if len(lan.DHCPRanges) == 0 {
		return none, nil
	}

	ranges, err := lan.Ranges()
	if err != nil {
		return nil, err
	}

	exempt, err := lan.ExemptDHCP()
	if err != nil {
		return nil, err
	}

	const unchecked = "the addresses of global.lan.dhcp_ranges are not checked"

	if req.Config.Global.DHCP.Type == config.DHCPNone {
		notes.notef("global.dhcp.type is none: %s", unchecked)

		return none, nil
	}

	entries, sources, err := leases.Read(req.Config.Global.DHCP, f.leaseFiles, f.now())
	none.unread = err != nil || len(sources) == 0

	switch {
	case err != nil:
		notes.notef("%s: %v", unchecked, err)

		return none, nil
	case len(sources) == 0:
		notes.notef("no DHCP lease database on this host: %s", unchecked)

		return none, nil
	}

	check := none
	check.exempt, check.ranges = exempt, ranges

	for _, entry := range entries {
		addr, parseErr := netip.ParseAddr(entry.IP)
		if parseErr != nil {
			continue
		}

		check.leased[addr] = append(check.leased[addr], entry.MAC)

		if entry.Status == leases.Active {
			check.current[addr] = entry
		}
	}

	return check, nil
}

// unchecked are the kinds of findings the leases that were not read leave out.
func (c *leaseCheck) unchecked() []string {
	if c.unread {
		return []string{kindNoLease}
	}

	return nil
}

// findings are the addresses of batch in a range that a MAC address uses without any lease of the database
// giving it that address: a fixed address set by hand, or one taken without asking DHCP. An expired lease
// still counts, since the ARP table keeps an entry long after its host has gone.
func (c *leaseCheck) findings(batch []observation, scope *lanScope, now time.Time) []finding {
	found := []finding{}

	for _, seen := range batch {
		pool := slices.IndexFunc(c.ranges, func(item config.AddressRange) bool { return item.Contains(seen.ip) })
		if pool < 0 || scope.own[seen.ip] || c.exempt.Allows(seen.ip, seen.mac) ||
			slices.Contains(c.leased[seen.ip], seen.mac) {
			continue
		}

		item := seen.finding(now, severityWarning, kindNoLease)
		item.Detail = "in the DHCP range " + c.ranges[pool].String() + " without a lease: a fixed address"

		if lease, leased := c.current[seen.ip]; leased {
			item.Previous = lease.MAC
			item.Detail = "in the DHCP range " + c.ranges[pool].String() + ", leased to " + lease.MAC

			if !lease.Expires.IsZero() {
				item.Detail += " until " + uniform.LocalTime(lease.Expires)
			}
		}

		found = append(found, item)
	}

	return found
}
