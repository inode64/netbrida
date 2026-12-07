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
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/leases"
	"github.com/inode64/netbrida/internal/transport/snmpclient"
)

const (
	paramLocalOnly = "local_only"
	localARPSource = "local"
)

func (f *functions) resolveSpec() *action.Spec {
	return (&resolveFunctions{network: f, run: runIP, now: time.Now, leaseFiles: leases.DefaultFiles()}).spec()
}

type resolveFunctions struct {
	network    *functions
	run        func(context.Context, ...string) ([]byte, error)
	now        func() time.Time
	leaseFiles []config.DHCP
}

func (r *resolveFunctions) spec() *action.Spec {
	return spec("resolve", "Look up IP addresses, MAC addresses and DHCP/DNS hostnames by IP, MAC fragment, "+
		"exact name or regular expression. Reads Linux routes, neighbors and local addresses, switch neighbor tables, "+
		"local DHCP leases, saved history and DNS. Shows sources, lease states and timestamps; "+
		"none proves the device is online. Give exactly one of ip, mac, name or regex.",
		r.resolveAddresses,
		slices.Concat([]action.Param{
			param("ip", action.String, false, "Exact IP address or unique configured/DHCP/DNS name to look up."),
			param(paramMAC, action.String, false, "MAC address or fragment, with any separators."),
			param(paramName, action.String, false, "Exact DHCP hostname, case-insensitive; DNS fallback when absent."),
			param(paramRegex, action.String, false, "Go regular expression matched against IP, canonical MAC or "+
				"DHCP hostname or DNS PTR name; use (?i) for case-insensitive matching and ^/$ to anchor."),
			param(paramLocalOnly, action.Boolean, false, "Read local Linux data, DHCP and history, without SNMP."),
			param(paramDHCPType, action.String, false, "DHCP format: auto (default), isc-dhcpd, dnsmasq or none."),
			param(paramDHCPDB, action.String, false, "Absolute lease database path; requires an explicit DHCP type."),
		}, selection("switch", false), []action.Param{locateParallel().param("Switches asked"), jsonParam()})...)
}

type addressMatch struct {
	IP        string `json:"ip"`
	MAC       string `json:"mac"`
	Source    string `json:"source"`
	Interface string `json:"interface"`
}

type addressReport struct {
	local   []neighbour
	Matches []addressMatch `json:"matches"`
	Notes   []string       `json:"notes"`
}

type neighborTable struct {
	err     error
	source  string
	entries []neighbour
}

func (r *resolveFunctions) resolveAddresses(ctx context.Context, req *action.Request) error {
	settings, err := resolveDHCPConfig(req)
	if err != nil {
		return err
	}

	// Per-call DHCP overrides also govern names supplied through the ip selector.
	queryConfig, queryRequest := *req.Config, *req
	queryConfig.Global.DHCP = settings
	queryRequest.Config = &queryConfig

	query, err := parseResolveQuery(ctx, &queryRequest)
	if err != nil {
		return err
	}

	report, err := r.network.lookupAddresses(ctx, req, query.mac, query.addr)
	if err != nil {
		return err
	}

	return r.completeLookup(ctx, req, report, settings, query)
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

	found := matchingAddresses(local, localARPSource, query, addr)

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

	return addressReport{local: local, Matches: found, Notes: notes.notes}, nil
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
		notes.notef("no switch to read: SNMP neighbor lookup skipped")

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
		notes.notef("no SNMP community: SNMP neighbor lookup skipped")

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
		if (query == "" && !addr.IsValid()) || (addr.IsValid() && entry.ip == addr) ||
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
