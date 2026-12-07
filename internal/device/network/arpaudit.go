package network

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/transport/snmpclient"
)

func (f *functions) arpAuditSpec() *action.Spec {
	return spec("arp-audit", "Audit the ARP table of this host against earlier runs, read only, as arpwatch "+
		"does: an address of this host held by another MAC address, an address whose MAC address changed or "+
		"went back to one it had, a MAC address holding several addresses, and an address the ARP table of a "+
		"switch gives another MAC address. The switches you may read tell by SNMP where each MAC address "+
		"hangs (forwarding table and LLDP-MIB) and their ARP tables (IP-MIB); without switches only this host's "+
		"table is read. What it sees stays in the state directory: the first run records a baseline, and "+
		"alerts stay reported for recent, also those arp-watch recorded. Pairings global.lan.expected lists, "+
		"such as VRRP or a radio answering for the hosts behind it, are no finding. The hosts of "+
		"global.lan.hosts are checked as alerts: another MAC address on the address of one, its MAC address on "+
		"another address, and one unseen for longer than it may be; to know who holds their addresses now, "+
		"it sends a byte to the discard port of those on the networks of this host, which makes the kernel ask "+
		"by ARP. The forwarding tables also tell, as warnings, a MAC address first learned on an access port "+
		"(new-device) and an access port with more MAC addresses than global.lan.max_port_macs (crowded-port), "+
		"and as an alert one with 256 or more (mac-flood); the ports of global.lan.uplinks are left out, and "+
		"those of global.lan.shared_ports but for a flood.",
		f.arpAudit,
		slices.Concat(lanParams(), selection("switch", false), []action.Param{
			param("stations", action.Boolean, false, "List every station: address, MAC address, maker, "+
				"interface, where a switch learned it and since when."),
			locateParallel().param("Switches asked"),
		}, reportParams(), []action.Param{warningsParam()})...,
	)
}

// severalAddresses is how many addresses a MAC address holds for a multi-ip warning.
const severalAddresses = 2

// arpReport is the JSON object of arp-audit and arp-watch.
type arpReport struct {
	// Frames is absent for an audit, but a capture reports it even when no frames arrived.
	Frames   *int              `json:"frames,omitempty"`
	Notes    []string          `json:"notes"`
	Stations []station         `json:"stations"`
	Findings []reportedFinding `json:"findings"`
	// Unanswered are the switches that did not answer: what they would tell is missing from Findings.
	Unanswered []string `json:"unanswered,omitempty"`
	Alerts     int      `json:"alerts"`
	Warnings   int      `json:"warnings"`
}

// station is an address of the ARP table of this host.
type station struct {
	FirstSeen time.Time `json:"first_seen"`
	IP        string    `json:"ip"`
	MAC       string    `json:"mac"`
	Vendor    string    `json:"vendor"`
	Interface string    `json:"interface"`
	Where     string    `json:"where,omitempty"`
}

func (f *functions) arpAudit(ctx context.Context, req *action.Request) error {
	scope, err := f.scope(req)
	if err != nil {
		return err
	}

	notes := &noter{req: req, notes: []string{}}

	view, err := f.readSwitches(ctx, req, notes)
	if err != nil {
		return err
	}

	watch, err := f.watchHosts(ctx, req.Config.Global.LAN.Hosts, scope, view, notes)
	if err != nil {
		return err
	}

	entries, err := neighbours(f.arp)
	if err != nil {
		return err
	}

	batch := observations(entries, scope, view)
	report := arpReport{
		Notes: nil, Stations: []station{}, Findings: nil, Frames: nil, Unanswered: view.unanswered, Alerts: 0,
		Warnings: 0,
	}
	now := f.now()

	run := &portAudit{lan: &req.Config.Global.LAN, view: view, notes: notes, batch: batch, scope: scope, now: now}

	var found []finding

	err = updateState(req.State(), func(state *lanState) {
		baseline := state.Updated.IsZero()
		fresh := state.merge(batch, scope, now)

		found = slices.Concat(onlyInfo(fresh), state.recentEvents(now, scope), view.findings(batch, scope, now),
			watch.findings(batch, view, state, now), f.accessFindings(state, run))
		report.Stations = f.stations(state, batch)

		notes.notef("%s: %d stations, %d new", scope.names(), len(batch), countKind(fresh, kindNew))

		if baseline {
			notes.notef("first run: baseline of %d stations recorded; later runs report the changes", len(batch))
		}
	})
	if err != nil {
		return err
	}

	report.Findings, report.Alerts, report.Warnings = settled(found)
	report.Notes = notes.notes

	err = printArpReport(req, &report)
	if err != nil {
		return err
	}

	return lanFindings(req, report.Alerts, report.Warnings)
}

func printArpReport(req *action.Request, report *arpReport) error {
	if req.Args.Bool(paramJSON) {
		return writeJSON(req, report)
	}

	if req.Args.Bool("stations") {
		err := printStations(req, report.Stations)
		if err != nil {
			return err
		}
	}

	err := printFindings(req, report.Findings)
	if err != nil {
		return err
	}

	counted(req, report.Alerts, report.Warnings, filepath.Join(req.State(), stateFile))

	return nil
}

func printStations(req *action.Request, stations []station) error {
	rows := make([][]string, 0, 1+len(stations))
	rows = append(rows, []string{"IP", headMAC, "VENDOR", headInterface, "WHERE", "FIRST SEEN"})

	for _, item := range stations {
		rows = append(rows, []string{
			item.IP, item.MAC, item.Vendor, item.Interface, cmp.Or(item.Where, noValue), localTime(item.FirstSeen),
		})
	}

	return uniform.PrintTable(req, rows)
}

// onlyInfo keeps the findings that are not kept as events, which the events of the state already report.
func onlyInfo(found []finding) []finding {
	return slices.DeleteFunc(slices.Clone(found), func(item finding) bool { return item.Severity != severityInfo })
}

func countKind(found []finding, kind string) int {
	count := 0

	for _, item := range found {
		if item.Kind == kind {
			count++
		}
	}

	return count
}

// stations lists the addresses of batch with their maker and since when they have their MAC address.
func (f *functions) stations(state *lanState, batch []observation) []station {
	prefixes := make([]string, 0, len(batch))

	for _, seen := range batch {
		if prefix, assigned := prefixOf(seen.mac); assigned {
			prefixes = append(prefixes, prefix)
		}
	}

	names := vendors(f.vendorFiles, prefixes)
	list := make([]station, 0, len(batch))

	for _, seen := range batch {
		list = append(list, station{
			FirstSeen: state.since(seen.ip, seen.mac), IP: seen.ip.String(), MAC: seen.mac,
			Vendor: vendorOf(names, seen.mac), Interface: seen.iface, Where: seen.where,
		})
	}

	return list
}

// observations are the entries of the ARP table of this host on the interfaces audited, with where a switch
// learned each MAC address, by address.
func observations(entries []neighbour, scope *lanScope, view *switchView) []observation {
	batch := []observation{}

	for _, entry := range entries {
		if scope.interfaces[entry.device] {
			batch = append(batch, observation{
				ip: entry.ip, mac: entry.mac, iface: entry.device, where: view.where[entry.mac].place,
			})
		}
	}

	slices.SortFunc(batch, func(left, right observation) int { return left.ip.Compare(right.ip) })

	return batch
}

// switchView is what the switches tell about the stations: the edge port each MAC address hangs from, and
// the MAC addresses their ARP tables give each address.
type switchView struct {
	where map[string]edge
	arp   map[netip.Addr][]arpSighting
	// unanswered are the switches that did not answer.
	unanswered []string
}

// edge is a switch port without an LLDP neighbor where a MAC address was learned, with how many addresses
// that port holds: the fewer, the nearer the device. Place is the switch name and the port name.
type edge struct {
	place, device, port string
	number, count       int
}

// arpSighting is a MAC address the ARP table of a switch gives an address.
type arpSighting struct{ mac, device string }

// readSwitches reads the switches asked for, every one the caller may read by default. Without switches or
// a community only this host's table is audited.
func (f *functions) readSwitches(ctx context.Context, req *action.Request, notes *noter) (*switchView, error) {
	view := &switchView{where: map[string]edge{}, arp: map[netip.Addr][]arpSighting{}, unanswered: nil}

	// Switches are optional unless some were asked for.
	if !req.Args.Has(paramDevices) && !req.Args.Has(paramTag) && !readableSwitch(req) {
		notes.notef("no switch to read: only the ARP table of this host is audited")

		return view, nil
	}

	switches, err := switchMembers(req)
	if err != nil {
		return view, err
	}

	secret, err := req.SNMPCommunity()
	if errors.Is(err, action.ErrNoCommunity) {
		notes.notef("no SNMP community: the switches are not read")

		return view, nil
	}

	if err != nil {
		return view, err
	}

	workers, err := locateParallel().workers(req)
	if err != nil {
		return view, err
	}

	options := &snmpclient.Options{Community: secret, Timeout: fleetTimeout, Retries: 1, Port: 0}
	bridges := make([]bridge, len(switches))
	tables := make([]map[netip.Addr]string, len(switches))

	forEach(ctx, len(switches), workers, func(index int) {
		host, _ := splitAddress(switches[index].device.Address)
		client := f.connect(host, options)

		bridges[index] = readBridge(ctx, client, netip.Addr{})
		if bridges[index].err == nil {
			tables[index] = arpEntries(ctx, client)
		}
	})

	if ctx.Err() != nil {
		return view, fmt.Errorf("arp-audit: %w", ctx.Err())
	}

	for index := range switches {
		view.add(switches[index].name, &bridges[index], tables[index], notes)
	}

	return view, nil
}

// readableSwitch reports whether the configuration has a switch the caller may read.
func readableSwitch(req *action.Request) bool {
	return slices.ContainsFunc(req.Config.Names(), func(name string) bool {
		device, err := req.Config.Device(name)

		return err == nil && device.Type == config.KindSwitch && req.Reads(device)
	})
}

// add records what one switch told.
func (v *switchView) add(name string, found *bridge, table map[netip.Addr]string, notes *noter) {
	switch {
	case found.err != nil:
		notes.notef("no answer from %s: %v", name, found.err)
		v.unanswered = append(v.unanswered, name)

		return
	case found.aggregate != "":
		notes.notef("%s", aggregateNote(name, found))
	case len(found.macs) == 0:
		notes.notef("%s: no forwarding table by SNMP", name)
	}

	_, counts := learned(found.macs)

	for _, seen := range found.macs {
		if len(peersOn(found.neighbors, seen.port, seen.mac)) > 0 {
			continue
		}

		known, ok := v.where[seen.mac]
		if !ok || counts[seen.port] < known.count {
			port := portName(found.ports, seen.port)
			v.where[seen.mac] = edge{
				place: name + " " + port, device: name, port: port, number: seen.port, count: counts[seen.port],
			}
		}
	}

	for addr, mac := range table {
		v.arp[addr] = append(v.arp[addr], arpSighting{mac: mac, device: name})
	}
}

// findings are what this run sees at once: a MAC address holding several addresses, an address of this host
// that the ARP table of a switch gives a foreign MAC address, and an address it gives another MAC address
// than this host's table, which can also be a stale entry of the switch.
func (v *switchView) findings(batch []observation, scope *lanScope, now time.Time) []finding {
	found := multiAddress(batch, scope, now)
	local := map[netip.Addr]observation{}

	for _, seen := range batch {
		local[seen.ip] = seen
	}

	for addr, sightings := range v.arp {
		for _, sight := range sightings {
			item := finding{
				At: now, Severity: severityWarning, Kind: kindConflict, IP: addr.String(), MAC: sight.mac,
				Previous: local[addr].mac, Interface: local[addr].iface, Where: "ARP table of " + sight.device,
				Detail: "this host has another MAC address for it",
			}

			if scope.own[addr] {
				item.Severity, item.Kind, item.Previous = severityAlert, kindGateway, ""
				item.Detail = "an address of this host given another MAC address"
			}

			claimed := scope.own[addr] && !scope.ownMACs[sight.mac]
			differs := local[addr].mac != "" && local[addr].mac != sight.mac

			if (claimed || (!scope.own[addr] && differs)) && !scope.expects(addr, sight.mac) {
				found = append(found, item)
			}
		}
	}

	return found
}

// multiAddress finds the MAC addresses that hold several addresses the configuration does not expect.
func multiAddress(batch []observation, scope *lanScope, now time.Time) []finding {
	byMAC := map[string][]observation{}

	for _, seen := range batch {
		if !scope.expects(seen.ip, seen.mac) {
			byMAC[seen.mac] = append(byMAC[seen.mac], seen)
		}
	}

	found := []finding{}

	for mac, held := range byMAC {
		if len(held) < severalAddresses {
			continue
		}

		addrs := make([]string, 0, len(held))
		for _, seen := range held {
			addrs = append(addrs, seen.ip.String())
		}

		found = append(found, finding{
			At: now, Severity: severityWarning, Kind: kindMultiIP, IP: addrs[0], MAC: mac, Previous: "",
			Interface: held[0].iface, Where: held[0].where, Detail: "holds " + strings.Join(addrs, ", "),
		})
	}

	return found
}

// arpEntries reads the IPv4 entries of the ARP tables of an agent, ipNetToPhysical else ipNetToMedia. They
// are a hint: an agent that walks them out of order gives what it gave until then.
func arpEntries(ctx context.Context, client snmpclient.Agent) map[netip.Addr]string {
	entries := map[netip.Addr]string{}

	for _, root := range []string{ipNetToPhysicalPhysAddress, ipNetToMediaPhysAddress} {
		prefix := strings.TrimPrefix(root, ".") + "."

		_ = client.Walk(ctx, root, false, func(variable snmpclient.Variable) error { //nolint:errcheck // See above.
			mac, isMAC := macValue(variable)
			addr, isIPv4 := arpIndex(strings.TrimPrefix(variable.OID, prefix), root == ipNetToPhysicalPhysAddress)

			if isMAC && isIPv4 {
				entries[addr] = mac
			}

			return nil
		})

		if len(entries) > 0 {
			break
		}
	}

	return entries
}

// arpIndex reads the IPv4 address at the end of an index of the ARP tables: ifIndex.1.4.a.b.c.d in
// ipNetToPhysical, ifIndex.a.b.c.d in ipNetToMedia.
func arpIndex(index string, physical bool) (netip.Addr, bool) {
	const ipv4Arcs = 4

	arcs := strings.Split(index, ".")
	if len(arcs) < ipv4Arcs+1 {
		return netip.Addr{}, false
	}

	tail := arcs[len(arcs)-ipv4Arcs:]
	if physical && (len(arcs) != ipv4Arcs+3 || arcs[1] != inetIPv4 || arcs[2] != strconv.Itoa(ipv4Arcs)) {
		return netip.Addr{}, false
	}

	addr, err := netip.ParseAddr(strings.Join(tail, "."))

	return addr, err == nil && addr.Is4()
}
