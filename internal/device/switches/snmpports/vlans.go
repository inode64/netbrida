package snmpports

import (
	"cmp"
	"context"
	"encoding/hex"
	"errors"
	"maps"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/transport/snmpclient"
)

// BRIDGE-MIB and Q-BRIDGE-MIB: the bridge ports, the VLANs by VLAN ID, and the PVID by bridge port. The
// port lists are bitmaps, the first bit the bridge port 1.
const (
	dot1dBasePortIfIndex = ".1.3.6.1.2.1.17.1.4.1.2"
	vlanStaticName       = ".1.3.6.1.2.1.17.7.1.4.3.1.1"
	vlanStaticEgress     = ".1.3.6.1.2.1.17.7.1.4.3.1.2"
	vlanStaticUntagged   = ".1.3.6.1.2.1.17.7.1.4.3.1.4"
	vlanCurrentEgress    = ".1.3.6.1.2.1.17.7.1.4.2.1.4"
	vlanCurrentUntagged  = ".1.3.6.1.2.1.17.7.1.4.2.1.5"
	dot1qPvid            = ".1.3.6.1.2.1.17.7.1.4.5.1.1"
	bitsPerOctet         = 8
	// firstPort is the bit of the lowest port in an octet of a PortList.
	firstPort = 0x80
	// maxPorts bounds the ports of one list, against an agent that names a range no switch has.
	maxPorts               = 4096
	jetstreamBridgeIfIndex = 49152
)

// TPLINK-DOT1Q-VLAN-MIB, for TP-Link JetStream switches without Q-BRIDGE-MIB VLANs: the ports by ifIndex with
// their number as 1/0/1 and their PVID, and the VLANs by VLAN ID with their port lists as text, such as
// "1/0/1-4,1/0/9,LAG1".
//
// The published MIB has the link type, the PVID and the LAG after the number, as a T2600G-28TS 2.0 answers. Later
// firmware, seen from the T2600G 3.0 of 2018 to Omada 6.4.2, has no link type and answers the PVID, the ingress
// check, the frame types accepted and the LAG: only there is a fifth column.
const (
	tplinkVlanPort       = ".1.3.6.1.4.1.11863.6.14.1.1.1.1."
	tplinkVlanPortNumber = tplinkVlanPort + "1"
	tplinkVlanPortPvid   = tplinkVlanPort + "3"
	tplinkVlanPortLater  = tplinkVlanPort + "2"
	tplinkVlanPortLag    = tplinkVlanPort + "5"
	tplinkVlanName       = ".1.3.6.1.4.1.11863.6.14.1.2.1.1.2"
	tplinkVlanTagged     = ".1.3.6.1.4.1.11863.6.14.1.2.1.1.3"
	tplinkVlanUntagged   = ".1.3.6.1.4.1.11863.6.14.1.2.1.1.4"
)

// vlanTables are where an agent keeps its VLANs with the columns of the static table of Q-BRIDGE-MIB, by
// VLAN ID, and its PVIDs, by bridge port.
type vlanTables struct {
	name, egress, untagged, pvid string
	// current tells that the agent may keep its VLANs in the current table instead, as Q-BRIDGE-MIB allows.
	current bool
}

func qBridgeTables() vlanTables {
	return vlanTables{
		name: vlanStaticName, egress: vlanStaticEgress, untagged: vlanStaticUntagged, pvid: dot1qPvid, current: true,
	}
}

// dlinkFTables are the VLAN tables of D-Link DGS-1210 F switches (firmware 6.x), which publish none in
// Q-BRIDGE-MIB: a copy of its static table, whose fifth column is the row status, and the PVID by port, which
// is the bridge port there. No MIB of them is published; they were read off the switches.
func dlinkFTables() vlanTables {
	const root = ".1.3.6.1.4.1.171.11.153.1000.7"

	return vlanTables{
		name: root + ".6.1.1", egress: root + ".6.1.2", untagged: root + ".6.1.4", pvid: root + ".7.1.1",
		current: false,
	}
}

var (
	errNoVlans = errors.New("the SNMP agent lists no VLANs in Q-BRIDGE-MIB, the D-Link DGS-1210 F VLAN " +
		"tables or the TP-Link VLAN MIB")
	// tplinkPorts are the port ranges of the TP-Link VLAN MIB, as LibreNMS reads them.
	tplinkPorts = regexp.MustCompile(`(LAG|\d+/\d+/)(\d+)(?:-(\d+))?`)
)

// vlanMap is the VLANs of a switch and the ports that carry them.
type vlanMap struct {
	names    map[int]string
	untagged map[int][]string
	tagged   map[int][]string
	pvid     map[string]string
	// ports lists the ports in the order of the switch.
	ports []string
}

func newVlanMap() *vlanMap {
	return &vlanMap{
		names: map[int]string{}, untagged: map[int][]string{}, tagged: map[int][]string{}, pvid: map[string]string{},
		ports: nil,
	}
}

func (f *functions) vlansSpec() *action.Spec {
	return spec("vlans", "Show the VLANs by SNMP, read only: each VLAN with its name and how many ports "+
		"carry it untagged and tagged, then each port with its PVID (the VLAN of the frames it receives "+
		"untagged), the VLANs it sends untagged and those it carries tagged. Reads Q-BRIDGE-MIB, and on "+
		"switches that do not publish their VLANs there the VLAN tables of D-Link DGS-1210 F switches and the "+
		"TP-Link VLAN MIB of JetStream switches.", f.vlans)
}

func (f *functions) vlans(ctx context.Context, req *action.Request) error {
	client, err := f.open(req)
	if err != nil {
		return err
	}

	vlans, err := readVlans(ctx, client)
	if err != nil {
		return err
	}

	if len(vlans.names) == 0 {
		return errNoVlans
	}

	ids := slices.Sorted(maps.Keys(vlans.names))
	rows := make([][]string, 0, len(ids))

	for _, id := range ids {
		rows = append(rows, []string{
			strconv.Itoa(id), cmp.Or(vlans.names[id], missing), strconv.Itoa(len(vlans.untagged[id])),
			strconv.Itoa(len(vlans.tagged[id])),
		})
	}

	err = uniform.PrintTable(req, append([][]string{{"VLAN", "NAME", "UNTAGGED", "TAGGED"}}, rows...))
	if err != nil {
		return err
	}

	req.Printf("")

	rows = make([][]string, 0, len(vlans.ports))

	for _, port := range vlans.ports {
		rows = append(rows, vlans.portRow(port))
	}

	return uniform.PrintTable(req, append([][]string{{headPort, "PVID", "UNTAGGED", "TAGGED"}}, rows...))
}

func readVlans(ctx context.Context, client snmpclient.Agent) (*vlanMap, error) {
	vlans, err := bridgeVlans(ctx, client, qBridgeTables())
	if err != nil {
		return nil, err
	}

	if len(vlans.names) > 0 {
		return vlans, nil
	}

	dlink, err := bridgeVlans(ctx, client, dlinkFTables())
	if err != nil {
		return nil, err
	}

	if len(dlink.names) > 0 {
		return dlink, nil
	}

	vendor, err := tplinkVlans(ctx, client)
	if err != nil {
		return nil, err
	}
	// An agent may publish its PVIDs without publishing VLAN membership.
	if len(vendor.names) > 0 || len(vlans.pvid) == 0 {
		return vendor, nil
	}

	return vlans, nil
}

func (v *vlanMap) portRow(name string) []string {
	return []string{name, valueOr(v.pvid[name]), vlanList(v.untagged, name), vlanList(v.tagged, name)}
}

// bridgeVlans reads the VLANs of tables with the shape of Q-BRIDGE-MIB: the static table, else the current one
// where the agent may keep them there.
func bridgeVlans(ctx context.Context, client snmpclient.Agent, tables vlanTables) (*vlanMap, error) {
	vlans := newVlanMap()

	columns, err := walk(ctx, client, dot1dBasePortIfIndex, tables.name, tables.egress, tables.untagged, tables.pvid)
	if err != nil {
		return nil, err
	}

	egress, untagged := columns[2], columns[3]
	if len(egress) == 0 && tables.current {
		current, currentErr := walk(ctx, client, vlanCurrentEgress, vlanCurrentUntagged)
		if currentErr != nil {
			return nil, currentErr
		}

		// The current table is indexed by a time mark and the VLAN ID.
		egress, untagged = lastIndex(current[0]), lastIndex(current[1])
	}

	if len(egress) == 0 && len(columns[4]) == 0 {
		return vlans, nil
	}

	names, err := bridgePortNames(ctx, client, columns[0])
	if err != nil {
		return nil, err
	}

	for index, ports := range egress {
		vlan, convErr := strconv.Atoi(index)
		if convErr == nil {
			vlans.names[vlan] = columns[1][index].Display()
			vlans.addMembers(vlan, names, members(ports), members(untagged[index]))
		}
	}

	for _, port := range slices.Sorted(maps.Keys(names)) {
		name := names[port]
		vlans.ports = append(vlans.ports, name)

		if pvid, found := columns[4][strconv.Itoa(port)]; found {
			vlans.pvid[name] = pvid.Value
		}
	}

	return vlans, nil
}

// addMembers files the ports of a VLAN as untagged, when plain holds them, or tagged.
func (v *vlanMap) addMembers(vlan int, names map[int]string, ports, plain []int) {
	for _, port := range ports {
		name := cmp.Or(names[port], "port "+strconv.Itoa(port))
		if slices.Contains(plain, port) {
			v.untagged[vlan] = append(v.untagged[vlan], name)
		} else {
			v.tagged[vlan] = append(v.tagged[vlan], name)
		}
	}
}

// bridgePortNames names the bridge ports by the ifName of their interface. TP-Link JetStream switches give
// no interface of a bridge port, whose ifIndex is then the port plus 49152.
func bridgePortNames(ctx context.Context, client snmpclient.Agent, bases table) (map[int]string, error) {
	interfaces := map[int]int{}

	for index, variable := range bases {
		port, portErr := strconv.Atoi(index)
		ifIndex, indexErr := strconv.Atoi(variable.Value)

		if portErr == nil && indexErr == nil {
			interfaces[port] = ifIndex
		}
	}

	if len(interfaces) == 0 {
		list, err := ports(ctx, client)
		if err != nil {
			return nil, err
		}

		for _, item := range list {
			if item.index > jetstreamBridgeIfIndex {
				interfaces[item.index-jetstreamBridgeIfIndex] = item.index
			}
		}
	}

	indexes := slices.Collect(maps.Values(interfaces))
	slices.Sort(indexes)

	columns, err := get(ctx, client, indexes, ifName, ifDescr)
	if err != nil {
		return nil, err
	}

	names := make(map[int]string, len(interfaces))

	for port, ifIndex := range interfaces {
		key := strconv.Itoa(ifIndex)
		names[port] = cmp.Or(columns[0][key].Display(), columns[1][key].Display(), "port "+strconv.Itoa(port))
	}

	return names, nil
}

// lastIndex keys a table by the last number of each index.
func lastIndex(values table) table {
	keyed := table{}

	for index, variable := range values {
		keyed[index[strings.LastIndex(index, ".")+1:]] = variable
	}

	return keyed
}

// members are the bridge ports of a PortList bitmap.
func members(list snmpclient.Variable) []int {
	data := []byte(list.Value)

	if list.Type == snmpclient.TagHexString {
		decoded, err := hex.DecodeString(list.Value)
		if err != nil {
			return nil
		}

		data = decoded
	}

	var ports []int

	for octet, value := range data {
		for bit := range bitsPerOctet {
			if value&(firstPort>>bit) != 0 {
				ports = append(ports, octet*bitsPerOctet+bit+1)
			}
		}
	}

	return ports
}

// tplinkPvids reads the PVIDs of the TP-Link VLAN MIB, by ifIndex, from the column the firmware keeps them in.
func tplinkPvids(ctx context.Context, client snmpclient.Agent) (table, error) {
	columns, err := walk(ctx, client, tplinkVlanPortLag, tplinkVlanPortPvid, tplinkVlanPortLater)
	if err != nil {
		return nil, err
	}

	if len(columns[0]) > 0 {
		return columns[2], nil
	}

	return columns[1], nil
}

// tplinkVlans reads the TP-Link VLAN MIB.
func tplinkVlans(ctx context.Context, client snmpclient.Agent) (*vlanMap, error) {
	vlans := newVlanMap()

	columns, err := walk(ctx, client, tplinkVlanPortNumber, tplinkVlanName, tplinkVlanTagged, tplinkVlanUntagged)
	if err != nil {
		return nil, err
	}

	pvids, err := tplinkPvids(ctx, client)
	if err != nil {
		return nil, err
	}

	byIndex := make([]int, 0, len(columns[0]))

	for index := range columns[0] {
		number, convErr := strconv.Atoi(index)
		if convErr == nil {
			byIndex = append(byIndex, number)
		}
	}

	slices.Sort(byIndex)

	for _, index := range byIndex {
		key := strconv.Itoa(index)
		port := columns[0][key].Display()
		vlans.ports = append(vlans.ports, port)
		vlans.pvid[port] = pvids[key].Value
	}

	for index, name := range columns[1] {
		vlan, convErr := strconv.Atoi(index)
		if convErr != nil {
			continue
		}

		vlans.names[vlan] = name.Display()
		vlans.tagged[vlan] = expandPorts(columns[2][index].Display())
		vlans.untagged[vlan] = expandPorts(columns[3][index].Display())
	}

	return vlans, nil
}

// expandPorts lists the ports of a TP-Link port list, such as 1/0/1-3 for 1/0/1, 1/0/2 and 1/0/3.
func expandPorts(text string) []string {
	var ports []string

	for _, match := range tplinkPorts.FindAllStringSubmatch(text, -1) {
		first, firstErr := strconv.Atoi(match[2])
		last, lastErr := strconv.Atoi(cmp.Or(match[3], match[2]))

		if firstErr != nil || lastErr != nil {
			continue
		}

		for number := first; number <= last && len(ports) < maxPorts; number++ {
			ports = append(ports, match[1]+strconv.Itoa(number))
		}
	}

	return ports
}

// vlanList lists the VLANs whose ports include port, with runs written as ranges, such as 10,20-23.
func vlanList(byVlan map[int][]string, port string) string {
	var ids []int

	for id, ports := range byVlan {
		if slices.Contains(ports, port) {
			ids = append(ids, id)
		}
	}

	if len(ids) == 0 {
		return missing
	}

	slices.Sort(ids)

	var parts []string

	for start := 0; start < len(ids); {
		end := start
		for end+1 < len(ids) && ids[end+1] == ids[end]+1 {
			end++
		}

		part := strconv.Itoa(ids[start])
		if end > start {
			part += "-" + strconv.Itoa(ids[end])
		}

		parts = append(parts, part)
		start = end + 1
	}

	return strings.Join(parts, ",")
}
