package network

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/transport/snmpclient"
)

const paramLocalOnly = "local_only"

func (f *functions) resolveSpec() *action.Spec {
	return spec("resolve", "Look up IP addresses from a MAC address (or a fragment), or MAC addresses "+
		"from an IP address. Reads this host's IPv4 ARP cache and the IPv4/IPv6 neighbor tables of the "+
		"configured switches by SNMP, without logging in or sending probes. Reports every matching "+
		"association and its source; cached entries do not prove the device is online. Give either ip or mac.",
		f.resolveAddresses,
		slices.Concat([]action.Param{
			param("ip", action.String, false, "IP address to look up, instead of mac."),
			param(paramMAC, action.String, false, "MAC address or fragment, with any separators, instead of ip."),
			param(paramLocalOnly, action.Boolean, false, "Read only this host's IPv4 ARP cache, without SNMP."),
		}, selection("switch", false), []action.Param{locateParallel().param("Switches asked"), jsonParam()})...)
}

type addressMatch struct {
	IP        string `json:"ip"`
	MAC       string `json:"mac"`
	Source    string `json:"source"`
	Interface string `json:"interface"`
}

type addressReport struct {
	Matches []addressMatch `json:"matches"`
	Notes   []string       `json:"notes"`
}

type neighborTable struct {
	err     error
	source  string
	entries []neighbour
}

func (f *functions) resolveAddresses(ctx context.Context, req *action.Request) error {
	query, addr, err := locateQuery(req)
	if err != nil {
		return err
	}

	if query == "" && !addr.IsValid() {
		return fmt.Errorf("%w: give ip or mac", action.ErrArguments)
	}

	report, err := f.lookupAddresses(ctx, req, query, addr)
	if err != nil {
		return err
	}

	rows := make([][]string, 0, len(report.Matches)+1)
	rows = append(rows, []string{"IP", headMAC, "SOURCE", headInterface})

	for _, entry := range report.Matches {
		rows = append(rows, []string{entry.IP, entry.MAC, entry.Source, entry.Interface})
	}

	return printReport(req, report, rows)
}

func (f *functions) lookupAddresses(
	ctx context.Context,
	req *action.Request,
	query string,
	addr netip.Addr,
) (addressReport, error) {
	workers, err := locateParallel().workers(req)
	if err != nil {
		return addressReport{}, err
	}

	notes := &noter{req: req, notes: []string{}}

	switches, err := resolveSwitches(req, notes)
	if err != nil {
		return addressReport{}, err
	}

	local, err := neighbours(f.arp)
	if err != nil {
		notes.notef("local ARP unavailable: %v", err)
	}

	found := matchingAddresses(local, "local", query, addr)

	remote, err := f.resolveSwitchAddresses(ctx, req, switches, workers, notes)
	if err != nil {
		return addressReport{}, err
	}

	for _, table := range remote {
		found = append(found, matchingAddresses(table.entries, table.source, query, addr)...)
	}

	if ctx.Err() != nil {
		return addressReport{}, fmt.Errorf("resolve: %w", ctx.Err())
	}

	slices.SortFunc(found, compareAddresses)
	found = slices.Compact(found)

	if len(found) == 0 {
		notes.notef(
			"no matching association in the neighbor tables read; generate traffic from the device and try again",
		)
	}

	return addressReport{Matches: found, Notes: notes.notes}, nil
}

func resolveSwitches(req *action.Request, notes *noter) ([]member, error) {
	selected := req.Args.Has(paramDevices) || req.Args.Has(paramTag)
	if req.Args.Bool(paramLocalOnly) {
		if selected {
			return nil, fmt.Errorf("%w: local_only cannot be combined with devices or tag", action.ErrArguments)
		}

		return nil, nil
	}

	if !selected && !readableSwitch(req) {
		notes.notef("no switch to read: only this host's IPv4 ARP cache is searched")

		return nil, nil
	}

	return switchMembers(req)
}

func (f *functions) resolveSwitchAddresses(
	ctx context.Context, req *action.Request, switches []member, workers int, notes *noter,
) ([]neighborTable, error) {
	if len(switches) == 0 {
		return nil, nil
	}

	secret, err := req.SNMPCommunity()
	if errors.Is(err, action.ErrNoCommunity) {
		notes.notef("no SNMP community: only this host's IPv4 ARP cache is searched")

		return nil, nil
	}

	if err != nil {
		return nil, err
	}

	options := &snmpclient.Options{Community: secret, Timeout: fleetTimeout, Retries: 1, Port: 0}
	tables := make([]neighborTable, len(switches))

	var finished atomic.Int64

	forEach(ctx, len(switches), workers, func(index int) {
		host, _ := splitAddress(switches[index].device.Address)
		tables[index].source = switches[index].name
		tables[index].entries, tables[index].err = addressEntries(ctx, f.connect(host, options))

		req.Statusf("resolve: %d of %d switches", finished.Add(1), len(switches))
	})

	for _, table := range tables {
		if table.err != nil {
			notes.notef("%s: neighbor table incomplete or unavailable: %v", table.source, table.err)
		}
	}

	return tables, nil
}

func matchingAddresses(entries []neighbour, source, query string, addr netip.Addr) []addressMatch {
	found := []addressMatch{}

	for _, entry := range entries {
		if (addr.IsValid() && entry.ip == addr) ||
			(query != "" && strings.Contains(strings.ReplaceAll(entry.mac, ":", ""), query)) {
			found = append(found, addressMatch{
				IP: entry.ip.String(), MAC: entry.mac, Source: source, Interface: entry.device,
			})
		}
	}

	return found
}

func compareAddresses(left, right addressMatch) int {
	return cmp.Or(strings.Compare(left.IP, right.IP), strings.Compare(left.MAC, right.MAC),
		strings.Compare(left.Source, right.Source), strings.Compare(left.Interface, right.Interface))
}

// Read both tables: some agents publish IPv6 only in ipNetToPhysical and IPv4 only in ipNetToMedia.
// Preserve conflicting entries and partial walks so the caller can show their sources and failures.
func addressEntries(ctx context.Context, client snmpclient.Agent) ([]neighbour, error) {
	var (
		entries  []neighbour
		failures []error
	)

	for _, root := range []string{ipNetToPhysicalPhysAddress, ipNetToMediaPhysAddress} {
		prefix := strings.TrimPrefix(root, ".") + "."

		err := client.Walk(ctx, root, false, func(variable snmpclient.Variable) error {
			index, under := strings.CutPrefix(strings.TrimPrefix(variable.OID, "."), prefix)
			if !under {
				return nil
			}

			addr, iface := neighborIndex(index, root == ipNetToPhysicalPhysAddress)

			mac, valid := macValue(variable)
			if addr.IsValid() && valid {
				entries = append(entries, neighbour{ip: addr, mac: mac, device: "ifIndex " + iface})
			}

			return nil
		})
		if err != nil {
			failures = append(failures, fmt.Errorf("walk %s: %w", root, err))
		}

		if ctx.Err() != nil {
			break
		}
	}

	return entries, errors.Join(failures...)
}

// neighborIndex validates the interface, address type, length and octets of an IP-MIB neighbor index.
func neighborIndex(index string, physical bool) (netip.Addr, string) {
	const (
		ipv4Size = 4
		ipv6Size = 16
	)

	arcs := strings.Split(index, ".")

	iface, err := strconv.ParseUint(arcs[0], 10, 31)
	if err != nil || iface == 0 {
		return netip.Addr{}, ""
	}

	size, start := ipv4Size, 1

	if physical {
		const physicalStart = 3
		if len(arcs) < physicalStart || (arcs[1] != inetIPv4 && arcs[1] != inetIPv6) {
			return netip.Addr{}, ""
		}

		start = physicalStart

		if arcs[1] == inetIPv6 {
			size = ipv6Size
		}

		if arcs[2] != strconv.Itoa(size) {
			return netip.Addr{}, ""
		}
	}

	if len(arcs) != start+size {
		return netip.Addr{}, ""
	}

	octets := make([]byte, size)

	for index, arc := range arcs[start:] {
		octet, parseErr := strconv.ParseUint(arc, 10, 8)
		if parseErr != nil {
			return netip.Addr{}, ""
		}

		octets[index] = byte(octet)
	}

	addr, _ := netip.AddrFromSlice(octets)

	return addr.Unmap(), strconv.FormatUint(iface, 10)
}
