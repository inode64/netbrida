package network

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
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
		"went back to one it had, a MAC address holding several addresses or taking another one within recent "+
		"(readdressed), and an address the ARP table of a switch gives another MAC address, with the switch "+
		"ports of the MAC addresses involved. The hosts of global.lan.change_exempt, by MAC address or address, "+
		"are left out of those changes. An address of global.lan.dhcp_ranges that no lease of the local DHCP "+
		"database gives its MAC address, a fixed address in the range, is a warning (no-lease), but for the "+
		"hosts of global.lan.dhcp_exempt. The switches you may read tell by SNMP where each MAC address "+
		"hangs (forwarding table and LLDP-MIB) and their ARP tables (IP-MIB), which it follows from run to run "+
		"as this host's: an address a switch gives another MAC address, or one it had, is an alert too, which "+
		"shows spoofing aimed at the switch or at hosts whose frames never reach this host. Without switches "+
		"only this host's table is read. What it sees stays in the state directory: the first run records a "+
		"baseline, and alerts stay reported for recent, also those arp-watch recorded. Pairings "+
		"global.lan.expected lists, such as VRRP or a radio answering for the hosts behind it, are no finding. "+
		"The hosts of global.lan.hosts are checked as alerts: another MAC address on the address of one, its "+
		"MAC address on another address or learned on another switch port than the one it names, and one "+
		"unseen for longer than it may be; to know who holds their addresses now, "+
		"it sends a byte to the discard port of those on the networks of this host, which makes the kernel ask "+
		"by ARP. The forwarding tables also tell, as warnings, a MAC address first learned on an access port "+
		"(new-device) and an access port with more MAC addresses than global.lan.max_port_macs (crowded-port), "+
		"and as an alert one with 256 or more (mac-flood); the ports of global.lan.uplinks are left out, and "+
		"those of global.lan.shared_ports but for a flood.",
		f.arpAudit,
		slices.Concat(lanParams(), switchSelection(), []action.Param{
			param(paramStations, action.Boolean, false, "List every station: address, MAC address, maker, "+
				"interface, where a switch learned it and since when."),
			switchesAsked(),
		}, reportParams(), []action.Param{warningsParam()})...,
	)
}

// severalAddresses is how many addresses a MAC address holds for a multi-ip warning.
const severalAddresses = 2

// arpReport is the JSON object of arp-audit and arp-watch.
type arpReport struct {
	arpSeen
	lanReport
}

// arpSeen is what arp-audit and arp-watch report besides their findings.
type arpSeen struct {
	// Frames is absent for an audit, but a capture reports it even when no frames arrived.
	Frames   *int      `json:"frames,omitempty"`
	Stations []station `json:"stations"`
}

// finish writes the report, with the stations when asked.
func (r *arpReport) finish(ctx context.Context, req *action.Request, notes *noter) error {
	return r.lanReport.finish(ctx, req, r, notes, func() error {
		if !req.Args.Bool(paramStations) {
			return nil
		}

		return printStations(req, r.Stations)
	}, stateFile)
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

	view, err := f.readSwitches(ctx, req, notes, "arp-audit")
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

	pools, err := f.leaseCheck(req, notes)
	if err != nil {
		return err
	}

	batch := observations(entries, scope, view)
	found, stations := []finding{}, []station{}
	now := f.now()

	run := &portAudit{lan: &req.Config.Global.LAN, view: view, notes: notes, batch: batch, scope: scope, now: now}

	err = updateState(req.State(), func(state *lanState) {
		state.forgetUplinks(view.uplinks, view.names)
		baseline := state.Updated.IsZero()
		fresh := slices.Concat(state.merge(batch, scope, now), state.mergeTables(view, scope, now))

		// What arp-watch kept knows no switch port: the switches tell it now, else earlier runs.
		recent := state.recentEvents(now, scope, view.asked)
		locate(recent, func(mac string) string { return cmp.Or(view.accessPlace(mac), state.placeOf(mac)) })

		found = slices.Concat(onlyInfo(fresh), recent, view.findings(batch, scope, now),
			pools.findings(batch, scope, now), watch.findings(batch, view, state, now), f.accessFindings(state, run),
			f.stationFindings(state, run))
		stations = f.stations(state, batch)

		notes.notef("%s: %d stations, %d new", scope.names(), len(batch), countKind(fresh, kindNew))

		if baseline {
			notes.notef("first run: baseline of %d stations recorded; later runs report the changes", len(batch))
		}
	})
	if err != nil {
		return err
	}

	report := &arpReport{Frames: nil, Stations: stations, lanReport: f.settle("arp-audit", once(found), view.unread())}
	report.Unchecked = slices.Concat(watch.unchecked(), pools.unchecked(), view.unchecked(req))

	return report.finish(ctx, req, notes)
}

func printStations(req *action.Request, stations []station) error {
	rows := make([][]string, 0, 1+len(stations))
	rows = append(rows, []string{"IP", headMAC, "VENDOR", headInterface, headWhere, "FIRST SEEN"})

	for _, item := range stations {
		rows = append(rows, []string{
			item.IP,
			item.MAC,
			item.Vendor,
			item.Interface,
			cmp.Or(item.Where, noValue),
			uniform.LocalTime(item.FirstSeen),
		})
	}

	return uniform.PrintTable(req, rows)
}

// once leaves the last of the findings that differ only in when and where they were seen: arp-watch keeps what lasts,
// such as an address without a lease, again on each of its runs, and this audit may find it too.
func once(found []finding) []finding {
	kept := make([]finding, 0, len(found))
	seen := map[reportedFinding]int{}

	for _, item := range found {
		same := item.reported()
		same.At, same.Where = time.Time{}, ""

		index, repeated := seen[same]
		if !repeated {
			seen[same] = len(kept)
			kept = append(kept, item)
		} else if item.At.After(kept[index].At) {
			item.Where = cmp.Or(item.Where, kept[index].Where)
			kept[index] = item
		}
	}

	return kept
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
	macs := make([]string, 0, len(batch))
	for _, seen := range batch {
		macs = append(macs, seen.mac)
	}

	names := f.makers(macs)
	list := make([]station, 0, len(batch))

	for _, seen := range batch {
		list = append(list, station{
			FirstSeen: state.since(&seen), IP: seen.ip.String(), MAC: seen.mac,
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
				ip: entry.ip, mac: entry.mac, iface: entry.device, where: view.accessPlace(entry.mac),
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
	// names are the interfaces SNMP names on the bridge ports of each switch.
	names map[string]map[int]string
	// learned are the MAC addresses in the forwarding tables, those behind an LLDP neighbor too.
	learned map[string]bool
	// asked are the switches this run asked, unanswered those that did not answer all, and blind those that
	// answered without a forwarding table to trust: the MAC addresses behind them are not told, or only on the
	// port of another switch toward them.
	asked      map[string]bool
	unanswered []string
	blind      []string
	// partial are those that told their ports but not their whole ARP table.
	partial []string
	// held are the MAC addresses learned on each port without an LLDP neighbor, by its place.
	held    map[string][]string
	uplinks []config.Uplink
}

// edge is a switch port without an LLDP neighbor where a MAC address was learned, with how many addresses
// that port holds: the fewer, the nearer the device. Place is the switch name and the port name; named tells
// that the port name is the one SNMP gives its interface, not its number, and uplink that global.lan.uplinks lists
// it. Rival is a port of another switch with as many addresses, which may be the one the device hangs from all the
// same, and may have a rival too.
type edge struct {
	rival               *edge
	place, device, port string
	number, count       int
	named, uplink       bool
}

// arpSighting is a MAC address the ARP table of a switch gives an address.
type arpSighting struct{ mac, device string }

// readSwitches reads the switches asked for, every one the caller may read by default. Without switches or
// a community only this host's table is audited. function is the one that reads them, which a read that is
// cancelled names.
func (f *functions) readSwitches(
	ctx context.Context, req *action.Request, notes *noter, function string,
) (*switchView, error) {
	view := &switchView{
		where: map[string]edge{}, arp: map[netip.Addr][]arpSighting{}, names: map[string]map[int]string{},
		asked: map[string]bool{}, unanswered: nil, blind: nil, partial: nil, learned: map[string]bool{},
		held: map[string][]string{}, uplinks: req.Config.Global.LAN.Uplinks,
	}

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
	tableErrs := make([]error, len(switches))

	forEach(ctx, len(switches), workers, func(index int) {
		reader := f.openSwitch(req, switches[index], options)

		bridges[index] = readBridge(ctx, &reader, netip.Addr{})
		if bridges[index].err == nil {
			tables[index], tableErrs[index] = arpEntries(ctx, reader.agent)
		}
	})

	if ctx.Err() != nil {
		return view, fmt.Errorf("%s: %w", function, ctx.Err())
	}

	for index := range switches {
		view.asked[switches[index].name] = true
		view.add(switches[index].name, &bridges[index], tables[index], notes)
		view.missing(switches[index].name, tableErrs[index], notes)
	}

	return view, nil
}

// readableSwitch reports whether the configuration has a switch the caller may read.
func readableSwitch(req *action.Request) bool {
	return slices.ContainsFunc(req.Config.Names(), func(name string) bool {
		device, err := req.Config.Device(name)

		return err == nil && !device.Disabled && device.Type == config.KindSwitch && req.Reads(device)
	})
}

// An uplink can see the same station on many switches. A change in which one learned fewer addresses
// must not move the station or replace its last known access port.
func (v *switchView) accessPlace(mac string) string {
	port := v.where[mac]
	if port.uplink {
		return ""
	}

	return port.place
}

// missing records that the ARP table of a switch was not read whole. Its ports are told all the same.
func (v *switchView) missing(name string, err error, notes *noter) {
	if err != nil {
		notes.notef("%s: its ARP table was not read whole: %v", name, err)

		v.partial = append(v.partial, name)
	}
}

// A LAN without switches only checks local ARP. When switches are configured, their tables can go missing.
func (v *switchView) unchecked(req *action.Request) []string {
	if len(v.learned) == 0 && readableSwitch(req) {
		return []string{kindHostPort, kindNewDevice, kindCrowdedPort, kindMACFlood}
	}

	// Other switches can still supply usable tables when a watched port cannot be checked.
	if len(v.unanswered) == 0 && slices.ContainsFunc(req.Config.Global.LAN.Hosts, func(host config.Host) bool {
		return host.Switch != "" && host.Watches(config.WatchPort) &&
			(!v.tells(&host) || v.where[host.HardwareAddr()].uplink)
	}) {
		return []string{kindHostPort}
	}

	return nil
}

// unread are the switches that did not tell all this run asked: it must not count as one that saw no problem there.
func (v *switchView) unread() []string {
	names := slices.Concat(v.unanswered, v.partial)
	slices.Sort(names)

	return slices.Compact(names)
}

// add records what one switch told.
func (v *switchView) add(name string, found *bridge, table map[netip.Addr]string, notes *noter) {
	for _, seen := range found.macs {
		v.learned[seen.mac] = true
	}

	switch {
	case found.err != nil:
		notes.notef("no answer from %s: %v", name, found.err)
		v.unanswered = append(v.unanswered, name)

		return
	case found.aggregate != "":
		notes.notef("%s", aggregateNote(name, found))

		v.blind = append(v.blind, name)
	case len(found.macs) == 0:
		notes.notef("%s: no forwarding table by SNMP", name)

		v.blind = append(v.blind, name)
	case found.lldpErr != nil:
		notes.notef("%s", lldpNote(name, found, "its ports are not told, as one may lead to another switch"))

		v.unanswered = append(v.unanswered, name)
		found.macs = nil
	}

	_, counts := learned(found.macs)
	v.names[name] = found.ports

	for _, seen := range found.macs {
		if len(peersOn(found, seen.port, seen.mac)) > 0 {
			continue
		}

		v.hangs(name, found, &seen, counts[seen.port])
	}

	for addr, mac := range table {
		v.arp[addr] = append(v.arp[addr], arpSighting{mac: mac, device: name})
	}
}

// hangs records that a switch learned a MAC address on a port without an LLDP neighbor that holds count of them,
// unless another port holds fewer. Of two that hold as many, one that leads to another switch is not where the
// device hangs.
func (v *switchView) hangs(name string, found *bridge, seen *sighting, count int) {
	port := portName(found.ports, seen.port)
	here := edge{
		place: name + " " + port, device: name, port: port, number: seen.port, count: count, rival: nil,
		// readBridge names a port SNMP gives no name by its number.
		named:  port != "" && port != "port "+strconv.Itoa(seen.port) && port != strconv.Itoa(seen.port),
		uplink: listedPort(v.uplinks, name, port, seen.port),
	}
	v.held[here.place] = append(v.held[here.place], seen.mac)
	known, ok := v.where[seen.mac]

	switch {
	case !ok || count < known.count:
		v.where[seen.mac] = here
	case count > known.count, here.uplink && !known.uplink:
	case known.uplink && !here.uplink:
		v.where[seen.mac] = here
	case known.device != name:
		here.rival = known.rival
		known.rival = &here
		v.where[seen.mac] = known
	case seen.port < known.number:
		// The table comes in no order: of two ports of a switch with as many addresses it is always the first.
		here.rival = known.rival
		v.where[seen.mac] = here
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
				Previous: local[addr].mac, Interface: local[addr].iface, Where: tableWhere(sight.device),
				Detail: "this host has another MAC address for it",
			}

			if scope.own[addr] {
				item.Severity, item.Kind, item.Previous = severityAlert, kindGateway, ""
				item.Detail = "an address of this host given another MAC address"
			}

			claimed := scope.own[addr] && !scope.ownMACs[sight.mac]
			differs := local[addr].mac != "" && local[addr].mac != sight.mac &&
				!scope.exempts(addr, sight.mac, local[addr].mac)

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

	// An IPv6 host holds several addresses by design: link-local, stable and temporary ones.
	for _, seen := range batch {
		if seen.ip.Is4() && !scope.expects(seen.ip, seen.mac) && !scope.exempts(seen.ip, seen.mac) {
			byMAC[seen.mac] = append(byMAC[seen.mac], seen)
		}
	}

	found := []finding{}

	for mac, held := range byMAC {
		// Both audits order the batch by IP. The same address can appear on several interfaces.
		held = slices.CompactFunc(held, func(a, b observation) bool { return a.ip == b.ip })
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

// arpEntries reads the IPv4 entries of the ARP tables of an agent, ipNetToPhysical else ipNetToMedia. With an
// error neither was whole, and they are those both gave until then.
func arpEntries(ctx context.Context, client snmpclient.Agent) (map[netip.Addr]string, error) {
	entries := map[netip.Addr]string{}

	var missing error

	for _, root := range []string{ipNetToPhysicalPhysAddress, ipNetToMediaPhysAddress} {
		table := map[netip.Addr]string{}

		err := walkNeighborTable(ctx, client, root, func(index, mac string) {
			if addr, isIPv4 := arpIndex(index, root == ipNetToPhysicalPhysAddress); isIPv4 {
				table[addr] = mac
			}
		})

		maps.Copy(entries, table)

		if err == nil && len(table) > 0 {
			return entries, nil
		}

		missing = firstError(missing, err)
	}

	return entries, missing
}

// arpIndex reads the IPv4 address at the end of an index of the ARP tables: ifIndex.1.4.a.b.c.d in
// ipNetToPhysical, ifIndex.a.b.c.d in ipNetToMedia.
func arpIndex(index string, physical bool) (netip.Addr, bool) {
	addr, _ := neighborIndex(index, physical)

	return addr, addr.Is4()
}
