package network

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/hostlookup"
	"github.com/inode64/netbrida/internal/transport/snmpclient"
)

// OIDs locate reads: the bridge ports of BRIDGE-MIB, the forwarding tables of Q-BRIDGE-MIB and BRIDGE-MIB,
// and the neighbors LLDP-MIB learned.
const (
	dot1dBasePortIfIndex = ".1.3.6.1.2.1.17.1.4.1.2"
	dot1dTpFdbPort       = ".1.3.6.1.2.1.17.4.3.1.2"
	dot1qTpFdbPort       = ".1.3.6.1.2.1.17.7.1.2.2.1.2"
	lldpLocChassisID     = ".1.0.8802.1.1.2.1.3.2.0"
	lldpRemEntry         = ".1.0.8802.1.1.2.1.4.1.1"
)

// Columns of the LLDP remote table.
const (
	lldpChassisColumn  = "5"
	lldpPortIDColumn   = "7"
	lldpPortDescColumn = "8"
	lldpSysNameColumn  = "9"
	// lldpCapEnabledColumn is lldpRemSysCapEnabled, the capabilities the neighbor has turned on.
	lldpCapEnabledColumn = "12"
)

// Capabilities of LldpSystemCapabilitiesMap, the bits of lldpRemSysCapEnabled.
const (
	capabilityBridge    = "bridge"
	capabilityRouter    = "router"
	capabilityTelephone = "telephone"
	bitsPerOctet        = 8
	firstBit            = 0x80
)

// lldpCapabilities names the bits of LldpSystemCapabilitiesMap in order, the first the most significant bit of
// the first octet.
func lldpCapabilities() []string {
	return []string{
		"other", "repeater", capabilityBridge, "wlan-access-point", capabilityRouter, capabilityTelephone, "docsis",
		"station-only",
	}
}

const (
	macOctets    = 6
	locateAtOnce = 8
	locateMost   = 32
	// jetstreamBridgeIfIndex is what the ifIndex of a bridge port of a TP-Link JetStream switch adds to it.
	jetstreamBridgeIfIndex = 49152
	// sharedPort is how many addresses a port without an LLDP neighbor holds before the table notes that
	// something, such as an unmanaged switch or an access point, sits behind it.
	sharedPort = 2
)

var (
	// macSeparators are what people write between the digits of a MAC address.
	macSeparators = regexp.MustCompile(`[\s:.-]`)
	// macDigits is a MAC address or a part of it, without separators.
	macDigits = regexp.MustCompile(`^[0-9a-f]{2,12}$`)
)

func locateParallel() parallel { return parallel{fallback: locateAtOnce, most: locateMost} }

// switchesAsked is the parallel parameter of the functions that ask the switches as locate does.
func switchesAsked() action.Param { return locateParallel().param("Switches asked") }

func (f *functions) locateSpec() *action.Spec {
	return spec("locate", "Find where a device is and which switches are neighbors, by SNMP over the "+
		"configured switches you may read, without logging in: the forwarding table (Q-BRIDGE-MIB, else "+
		"BRIDGE-MIB) and the LLDP-MIB neighbors. With mac, or with ip, whose MAC address comes from the ARP "+
		"table of this host or of the switches (IP-MIB), a table of MAC, maker, switch, port, its state, speed "+
		"and description, and VLAN: the ports without an LLDP neighbor first, as that is where the device "+
		"hangs; a port with an LLDP neighbor is marked as an uplink. Then the neighbors of every switch, and "+
		"the switches that did not answer. Also match clients directly attached to readable UniFi devices.",
		f.locate,
		slices.Concat([]action.Param{
			param(paramMAC, action.String, false, "MAC address, or part of it (any separators); without it or "+
				"ip, only the neighbors and how many addresses each switch learned."),
			param(paramIP, action.String, false, "IP address or unique DHCP/DNS name of the device, instead of mac."),
		}, switchSelection(), []action.Param{
			switchesAsked(),
		})...,
	)
}

// sighting is a MAC address in the forwarding table of a switch.
type sighting struct {
	mac, vlan string
	port      int
}

// neighbor is what LLDP learned on a local port.
type neighbor struct {
	// chassis is the chassis ID when it is a MAC address, as on most devices, and chassisID as the switch gives it.
	system, port, chassis, chassisID string
	// capabilities are those the neighbor turned on, such as bridge or router.
	capabilities []string
	local        int
}

// bridge is what locate read from one switch.
type bridge struct {
	err error
	// lldpErr tells why the switch did not tell all its neighbors, or which aggregation they are on: a port may
	// lead to another switch then.
	lldpErr error
	// arpErr tells why arp may be empty though the switch knows the address.
	arpErr error
	// ports names the bridge ports by the ifName of their interface, and interfaces gives that ifIndex.
	ports      map[int]string
	interfaces map[int]int
	// members maps the bridge ports that belong to a link aggregation to the bridge port of the aggregation. The
	// neighbors are on the members, and the addresses behind them on the aggregation.
	members map[int]int
	// arp is the MAC address the ARP table of the switch gives for the IP address asked for.
	arp string
	// aggregate is a link aggregation the forwarding table never names; macs is then empty, since the table
	// puts the addresses learned there on other ports.
	aggregate string
	macs      []sighting
	neighbors []neighbor
}

func (f *functions) locate(ctx context.Context, req *action.Request) error {
	query, addr, err := locateQuery(ctx, req)
	if err != nil {
		return err
	}

	members, workers, err := locateParallel().members(req)
	if err != nil {
		return err
	}

	var (
		switches   []member
		hasManaged bool
	)

	for _, item := range members {
		if item.device.Type == config.KindSwitch {
			switches = append(switches, item)
		}

		hasManaged = hasManaged || item.device.Type == config.KindUniFi
	}

	if len(switches) == 0 && !hasManaged {
		return fmt.Errorf("%w: no switch is available", action.ErrArguments)
	}

	if len(switches) > 0 {
		err = f.locateSwitches(ctx, req, switches, query, addr, workers)
	}

	if !hasManaged {
		return err
	}

	return errors.Join(err, locateManaged(ctx, req, members, query, addr))
}

func (f *functions) locateSwitches(
	ctx context.Context,
	req *action.Request,
	switches []member,
	query string,
	addr netip.Addr,
	workers int,
) error {
	secret, err := req.SNMPCommunity()
	if err != nil {
		return err
	}

	options := &snmpclient.Options{Community: secret, Timeout: fleetTimeout, Retries: 1, Port: 0}
	bridges := make([]bridge, len(switches))

	var finished atomic.Int64

	forEach(ctx, len(switches), workers, func(index int) {
		reader := f.openSwitch(req, switches[index], options)
		bridges[index] = readBridge(ctx, &reader, addr)

		req.Statusf("locate: %d of %d switches", finished.Add(1), len(switches))
	})

	if ctx.Err() != nil {
		return fmt.Errorf("locate: %w", ctx.Err())
	}

	if addr.IsValid() {
		name := req.Args.String(paramIP)

		target, lookupErr := hostlookup.Lookup(ctx, req.LookupConfig(name), name)
		if lookupErr != nil {
			return lookupErr
		}

		query = strings.ReplaceAll(target.MAC, ":", "")
		if query == "" {
			query = f.resolve(req, addr, switches, bridges)
		}
	}

	if query != "" {
		err = f.printSightings(ctx, req, query, switches, bridges, options)
		if err != nil {
			return err
		}
	}

	printNeighbors(req, query == "" && !addr.IsValid(), switches, bridges)

	return nil
}

// locateQuery reads mac or ip: the hex digits of a MAC address, or an IP address.
func locateQuery(ctx context.Context, req *action.Request) (string, netip.Addr, error) {
	query, err := macQuery(req.Args.String(paramMAC))
	if err != nil {
		return "", netip.Addr{}, err
	}

	addr, err := ipQuery(ctx, req, req.Args.String(paramIP))
	if err != nil {
		return "", netip.Addr{}, err
	}

	if query != "" && addr.IsValid() {
		return "", netip.Addr{}, fmt.Errorf("%w: give mac or ip, not both", action.ErrArguments)
	}

	return query, addr, nil
}

// resolve finds the MAC address of addr in the ARP table of this host, else of the switches, and returns
// its digits; empty when no table holds it.
func (f *functions) resolve(req *action.Request, addr netip.Addr, switches []member, bridges []bridge) string {
	mac, source := localMAC(f.arp, addr), thisHost

	for index := range bridges {
		if mac == "" && bridges[index].arp != "" {
			mac, source = bridges[index].arp, switches[index].name
		}
	}

	if mac == "" {
		for index := range bridges {
			if bridges[index].arpErr != nil {
				req.Printf("%s: its ARP table was not read whole: %v", switches[index].name, bridges[index].arpErr)
			}
		}

		req.Printf("no ARP table of this host or of the switches holds %s: the device may be silent or on "+
			"a network they do not route; ping it from a host of its network and try again", addr)

		return ""
	}

	req.Printf("%s is %s", addr, inTables(mac, source))

	return strings.ReplaceAll(mac, ":", "")
}

// macQuery returns the hex digits of a MAC address or part of it, lower case.
func macQuery(value string) (string, error) {
	if value == "" {
		return "", nil
	}

	digits := strings.ToLower(macSeparators.ReplaceAllString(value, ""))
	if !macDigits.MatchString(digits) {
		return "", fmt.Errorf("%w: %q is not a MAC address or part of one", action.ErrArguments, value)
	}

	return digits, nil
}

// matchesMAC compares a canonical address with the digits of a query. An empty query selects all.
func matchesMAC(mac, query string) bool {
	return strings.Contains(strings.ReplaceAll(mac, ":", ""), query)
}

// switchMembers lists the switches among the devices asked for, or every switch the caller may read.
func switchMembers(req *action.Request) ([]member, error) {
	members, err := fleetMembers(req)
	if err != nil {
		return nil, err
	}

	switches := slices.DeleteFunc(members, func(item member) bool { return item.device.Type != config.KindSwitch })
	if len(switches) == 0 {
		return nil, fmt.Errorf("%w: no switch is available", action.ErrArguments)
	}

	return switches, nil
}

func readBridge(ctx context.Context, reader *switchReader, addr netip.Addr) bridge {
	client := reader.agent
	result := bridge{
		err: nil, ports: map[int]string{}, interfaces: map[int]int{}, arp: "", aggregate: "", macs: nil, neighbors: nil,
		lldpErr: nil, arpErr: nil, members: nil,
	}

	bases, err := column(ctx, client, dot1dBasePortIfIndex)
	if err != nil {
		result.err = err

		return result
	}

	// The ports of an agent without names keep their numbers. With an error the agent has them: a port would seem to
	// be another than the one the configuration names.
	names, err := column(ctx, client, ifName)
	if err != nil {
		result.err = err

		return result
	}

	result.interfaces = bridgeInterfaces(bases, names)

	for port, ifIndex := range result.interfaces {
		result.ports[port] = cmp.Or(names[strconv.Itoa(ifIndex)], "port "+strconv.Itoa(port))
	}

	result.macs, result.err = forwarding(ctx, reader, result.interfaces)
	if result.err == nil {
		result.aggregate = unnamedAggregate(ctx, client, &result)
		if result.aggregate != "" {
			result.macs = nil
		}

		result.neighbors, result.lldpErr = neighbors(ctx, client)
	}

	if result.lldpErr == nil && len(result.neighbors) > 0 {
		result.readMembers(ctx, client)
	}

	if result.err == nil && addr.IsValid() {
		result.arp, result.arpErr = arpMAC(ctx, client, addr)
	}

	return result
}

// readMembers reads the members of the link aggregations addresses were learned on, those a neighbor may be behind:
// asking for the ports without one spares the whole ifStackTable, long on some switches. A failure only counts when
// the forwarding table does not name the port of a neighbor, which may then be a member.
func (b *bridge) readMembers(ctx context.Context, client snmpclient.Agent) {
	learned, linked := map[int]bool{}, map[int]bool{}
	for _, seen := range b.macs {
		learned[seen.port] = true
	}

	hidden := false

	for index := range b.neighbors {
		linked[b.neighbors[index].local] = true
		hidden = hidden || !learned[b.neighbors[index].local]
	}

	roots := []string{}

	for _, port := range slices.Sorted(maps.Keys(learned)) {
		if ifIndex := b.interfaces[port]; ifIndex > 0 && !linked[port] {
			roots = append(roots, ifStackStatus+"."+strconv.Itoa(ifIndex))
		}
	}

	members, err := aggregated(ctx, client, b, roots)
	b.members = members

	if hidden {
		b.lldpErr = err
	}
}

// bridgeInterfaces maps each bridge port to its ifIndex, from dot1dBasePortIfIndex.
func bridgeInterfaces(bases, names map[string]string) map[int]int {
	interfaces := map[int]int{}

	for index, value := range bases {
		port, portErr := strconv.Atoi(index)
		ifIndex, indexErr := strconv.Atoi(value)

		if portErr == nil && indexErr == nil {
			interfaces[port] = ifIndex
		}
	}

	if len(interfaces) > 0 {
		return interfaces
	}

	// TP-Link JetStream switches give no interface of a bridge port, whose ifIndex is the port plus 49152.
	for index := range names {
		ifIndex, convErr := strconv.Atoi(index)
		if convErr == nil && ifIndex > jetstreamBridgeIfIndex {
			interfaces[ifIndex-jetstreamBridgeIfIndex] = ifIndex
		}
	}

	return interfaces
}

// forwarding reads the forwarding table of Q-BRIDGE-MIB, with the VLAN (the filtering database) of each
// address, else that of BRIDGE-MIB, which switches without VLAN learning keep. Some agents give it out of
// order now and then, so the walk takes that.
func forwarding(ctx context.Context, reader *switchReader, interfaces map[int]int) ([]sighting, error) {
	release, err := reader.turn(ctx)
	if err != nil {
		return nil, err
	}

	defer release()

	var macs []sighting

	for _, root := range []string{dot1qTpFdbPort, dot1dTpFdbPort} {
		ports, err := column(ctx, snmpclient.Refreshed(snmpclient.Unordered(reader.agent)), root)
		if err != nil {
			return nil, err
		}

		for index, value := range ports {
			port, convErr := strconv.Atoi(value)

			// Port 0 is the switch itself or an address it does not know the port of.
			if convErr != nil || port == 0 {
				continue
			}

			mac, prefix := snmpclient.MACIndex(index)
			if mac != "" {
				macs = append(macs, sighting{
					mac: mac, vlan: prefix, port: bridgePort(interfaces, port),
				})
			}
		}

		if len(macs) > 0 {
			break
		}
	}

	return macs, nil
}

// unnamedAggregate is a port-channel of the bridge that is up and that the forwarding table never names. A
// TP-Link SG3428 puts the addresses it learns on its port-channel on access ports instead, and not the same
// ones from one reading to the next: such a table tells no port right.
func unnamedAggregate(ctx context.Context, client snmpclient.Agent, found *bridge) string {
	named := map[int]bool{}
	for _, seen := range found.macs {
		named[seen.port] = true
	}

	for _, port := range slices.Sorted(maps.Keys(found.ports)) {
		name := found.ports[port]
		if len(found.macs) == 0 || named[port] || !strings.HasPrefix(strings.ToLower(name), "port-channel") {
			continue
		}

		status, err := client.Get(ctx, ifOperStatus+"."+strconv.Itoa(found.interfaces[port]))
		if err == nil && len(status) == 1 && status[0].Value == statusUp {
			return name
		}
	}

	return ""
}

// aggregateNote tells why a switch gives no forwarding table: it never names its link aggregation there.
func aggregateNote(name string, found *bridge) string {
	return fmt.Sprintf("%s: the forwarding table never names %s, a link aggregation, and puts the addresses "+
		"learned there on other ports: not used", name, found.aggregate)
}

// bridgePort is the bridge port a forwarding table names. A TP-Link SG3428 numbers its bridge ports by their
// ifIndex, the port plus 49152, and its Q-BRIDGE table by the port alone.
func bridgePort(interfaces map[int]int, port int) int {
	_, known := interfaces[port]
	_, shifted := interfaces[port+jetstreamBridgeIfIndex]

	if !known && shifted {
		return port + jetstreamBridgeIfIndex
	}

	return port
}

// neighbors reads the LLDP remote table, indexed by time mark, local port and remote index. The local
// port is the bridge port on bridges, as LLDP-MIB asks; lldpLocPortId names the ports a bridge does not. An agent
// without LLDP-MIB gives none; an error is one that has it and did not tell all.
func neighbors(ctx context.Context, client snmpclient.Agent) ([]neighbor, error) {
	// Some agents, such as a TP-Link SG2210MP 4.20, give the rows out of order, where an ordered walk stops.
	remote, err := snmpclient.ReadTable(ctx, snmpclient.Unordered(client), lldpRemEntry)
	if err != nil {
		return nil, fmt.Errorf("LLDP neighbors: %w", err)
	}

	found := make([]neighbor, 0, len(remote))

	// A neighbor may send no name, but its port leads to it all the same.
	for _, index := range remote.Indexes("") {
		row := remote[index]
		parts := strings.Split(index, ".")

		// The time mark, the local port and the remote index.
		const indexParts, localPart = 3, 1
		if len(parts) != indexParts {
			continue
		}

		local, convErr := strconv.Atoi(parts[localPart])
		if convErr != nil {
			continue
		}

		// Without a chassis ID that is a MAC address the neighbor counts as an uplink.
		chassis, _ := chassisMAC(row[lldpChassisColumn])

		found = append(found, neighbor{
			system:  cmp.Or(row[lldpSysNameColumn].Text(), "?"),
			port:    cmp.Or(row[lldpPortDescColumn].Text(), row[lldpPortIDColumn].Text(), "?"),
			chassis: chassis, chassisID: row[lldpChassisColumn].Value, local: local,
			capabilities: capabilitiesOf(row[lldpCapEnabledColumn]),
		})
	}

	return found, nil
}

// lldpNote tells that the neighbors of a switch were not read, and what that leaves out.
func lldpNote(name string, found *bridge, missing string) string {
	return fmt.Sprintf("%s: %v: %s", name, found.lldpErr, missing)
}

// capabilitiesOf names the bits a value of LldpSystemCapabilitiesMap sets.
func capabilitiesOf(variable snmpclient.Variable) []string {
	data, isOctets := octetsOf(variable)
	if !isOctets {
		return nil
	}

	var names []string

	for bit, name := range lldpCapabilities() {
		if octet := bit / bitsPerOctet; octet < len(data) && data[octet]&(firstBit>>(bit%bitsPerOctet)) != 0 {
			names = append(names, name)
		}
	}

	return names
}

// row is a line of the MAC table.
type row struct {
	mac, vendor, device, port, state, vlan, description, note string
	// switchIndex is the switch of the row among those asked, and ifIndex the interface of its port.
	switchIndex, ifIndex int
	uplink               bool
}

func (f *functions) printSightings(
	ctx context.Context, req *action.Request, query string, switches []member, bridges []bridge,
	options *snmpclient.Options,
) error {
	rows := make([]row, 0, len(switches))

	for index := range switches {
		if bridges[index].aggregate != "" {
			req.Printf("%s", aggregateNote(switches[index].name, &bridges[index]))
		}

		rows = append(rows, sightingRows(query, index, switches[index].name, &bridges[index])...)
	}

	if len(rows) == 0 {
		req.Printf("no switch has learned a MAC address matching %q", cmp.Or(req.Args.String(paramMAC), query))

		return nil
	}

	// The ports without a neighbor first: that is where the device hangs.
	uplinks := func(line row) int {
		if line.uplink {
			return 1
		}

		return 0
	}

	slices.SortStableFunc(rows, func(left, right row) int {
		return cmp.Or(uplinks(left)-uplinks(right), strings.Compare(left.mac, right.mac),
			strings.Compare(left.device, right.device), strings.Compare(left.port, right.port))
	})

	f.describeRows(ctx, rows, switches, options)

	return printRows(req, rows)
}

// learned counts the MAC addresses a switch learned, in all and by bridge port. A host in several VLANs,
// such as a hypervisor with tagged VLANs, has an entry in each but is one address.
func learned(macs []sighting) (int, map[int]int) {
	all := map[string]bool{}
	onPort := map[sighting]bool{}
	counts := map[int]int{}

	for _, seen := range macs {
		all[seen.mac] = true

		key := sighting{mac: seen.mac, vlan: "", port: seen.port}
		if !onPort[key] {
			onPort[key] = true
			counts[seen.port]++
		}
	}

	return len(all), counts
}

// sightingRows are the rows of the addresses matching query on one switch.
func sightingRows(query string, switchIndex int, name string, found *bridge) []row {
	_, counts := learned(found.macs)

	var rows []row

	for _, seen := range found.macs {
		if !matchesMAC(seen.mac, query) {
			continue
		}

		line := row{
			mac: seen.mac, vendor: "-", device: name, port: portName(found.ports, seen.port), state: "-",
			vlan: cmp.Or(seen.vlan, "-"), description: "", note: "", switchIndex: switchIndex,
			ifIndex: found.interfaces[seen.port], uplink: false,
		}

		// A camera or an access point may speak LLDP itself: then it is the neighbor, not something behind.
		itself := slices.IndexFunc(found.neighbors, func(peer neighbor) bool {
			return found.on(seen.port, peer.local) && peer.chassis == seen.mac
		})

		if peers := peersOn(found, seen.port, seen.mac); len(peers) > 0 {
			line.uplink, line.note = true, "uplink to "+strings.Join(peers, ", ")
		} else if itself >= 0 {
			line.note = "LLDP: " + found.neighbors[itself].system + " " + found.neighbors[itself].port
		} else if counts[seen.port] >= sharedPort {
			line.note = fmt.Sprintf("%d addresses on the port", counts[seen.port])
		}

		rows = append(rows, line)
	}

	return rows
}

// describeRows adds what tells what is connected without asking interfaces: the maker of each address and
// the state, speed and description of each port.
func (f *functions) describeRows(ctx context.Context, rows []row, switches []member, options *snmpclient.Options) {
	macs := make([]string, 0, len(rows))
	asked := map[int][]int{}

	for _, line := range rows {
		macs = append(macs, line.mac)

		if line.ifIndex > 0 && !slices.Contains(asked[line.switchIndex], line.ifIndex) {
			asked[line.switchIndex] = append(asked[line.switchIndex], line.ifIndex)
		}
	}

	names := f.makers(macs)
	contexts := map[[2]int][3]string{}

	for switchIndex, indexes := range asked {
		host, _ := switches[switchIndex].device.HostPort("")
		readContext(ctx, f.connect(host, options), contexts, switchIndex, indexes)
	}

	for index := range rows {
		line := &rows[index]
		known := contexts[[2]int{line.switchIndex, line.ifIndex}]
		line.vendor = vendorOf(names, line.mac)
		line.state = portState(known[0], known[1])
		line.description = known[2]
	}
}

// readContext asks one switch for the state, speed and description of the ports of indexes.
func readContext(
	ctx context.Context,
	client snmpclient.Agent,
	contexts map[[2]int][3]string,
	switchIndex int,
	indexes []int,
) {
	for chunk := range slices.Chunk(indexes, getChunk/3) { //nolint:mnd // Three OIDs per port.
		oids := make([]string, 0, getChunk)

		for _, ifIndex := range chunk {
			key := "." + strconv.Itoa(ifIndex)
			oids = append(oids, ifOperStatus+key, ifHighSpeed+key, ifAlias+key)
		}

		// A port whose state the switch does not tell keeps a dash.
		variables, _ := client.Get(ctx, oids...) //nolint:errcheck // See above.
		for _, variable := range variables {
			storeContext(contexts, switchIndex, variable)
		}
	}
}

// storeContext keeps an answer about a port: its state, speed or description.
func storeContext(contexts map[[2]int][3]string, switchIndex int, variable snmpclient.Variable) {
	for position, column := range []string{ifOperStatus, ifHighSpeed, ifAlias} {
		index, found := strings.CutPrefix(variable.OID, strings.TrimPrefix(column, ".")+".")
		ifIndex, err := strconv.Atoi(index)

		if found && err == nil {
			known := contexts[[2]int{switchIndex, ifIndex}]
			known[position] = variable.Text()
			contexts[[2]int{switchIndex, ifIndex}] = known
		}
	}
}

func printRows(req *action.Request, rows []row) error {
	table := make([][]string, 0, 1+len(rows))
	table = append(table, []string{headMAC, "VENDOR", headSwitch, "PORT", headState, "VLAN", "DESCRIPTION", "NOTE"})

	for _, line := range rows {
		table = append(table, []string{
			line.mac, line.vendor, line.device, line.port, line.state, line.vlan, line.description, line.note,
		})
	}

	return uniform.PrintTable(req, table)
}

func portName(ports map[int]string, port int) string {
	return cmp.Or(ports[port], strconv.Itoa(port))
}

// on tells whether the bridge port local is port, or a member of the link aggregation port is.
func (b *bridge) on(port, local int) bool {
	aggregate, member := b.members[local]

	return local == port || member && aggregate == port
}

// peersOn names the neighbors LLDP learned on a bridge port, or on the members of the link aggregation it is, but
// the device whose MAC address is mac.
func peersOn(found *bridge, port int, mac string) []string {
	var peers []string

	for _, peer := range found.neighbors {
		if found.on(port, peer.local) && (mac == "" || peer.chassis != mac) {
			peers = append(peers, peer.system+" "+peer.port)
		}
	}

	slices.Sort(peers)

	return peers
}

// printNeighbors writes the LLDP neighbors of each switch, with how many addresses it learned when no MAC
// was asked for, and the switches that did not answer.
func printNeighbors(req *action.Request, counted bool, switches []member, bridges []bridge) {
	req.Printf("neighbors:")

	var silent []string

	for index, item := range switches {
		found := bridges[index]
		if found.err != nil {
			silent = append(silent, item.name+": "+found.err.Error())

			continue
		}

		heading := item.name

		switch {
		case !counted:
		case found.aggregate != "":
			req.Printf("  %s", aggregateNote(item.name, &found))
		default:
			total, _ := learned(found.macs)
			heading += fmt.Sprintf(" (%d addresses)", total)
		}

		// With neighbors, what failed is which link aggregation they are on.
		if found.lldpErr != nil {
			req.Printf("  %s: not read, so a port above may lead to another switch: %v", heading, found.lldpErr)
		}

		if len(found.neighbors) == 0 && found.lldpErr != nil {
			continue
		}

		if len(found.neighbors) == 0 {
			req.Printf("  %s: none by LLDP", heading)

			continue
		}

		links := make([]string, 0, len(found.neighbors))
		for _, peer := range found.neighbors {
			links = append(links, fmt.Sprintf("%s -> %s %s", portName(found.ports, peer.local), peer.system, peer.port))
		}

		slices.Sort(links)
		req.Printf("  %s: %s", heading, strings.Join(links, "; "))
	}

	for _, line := range silent {
		req.Printf("no answer from %s", line)
	}
}
