package network

import (
	"cmp"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/device/uniform"
)

// Severities of the findings of the LAN audits: an alert counts for strict, a warning only with warnings too,
// and info never.
const (
	severityAlert   = "alert"
	severityWarning = "warning"
	severityInfo    = "info"
)

// Kinds of findings of the ARP audits.
const (
	kindChanged    = "changed"
	kindReassigned = "reassigned"
	kindFlipFlop   = "flip-flop"
	kindNew        = "new"
	kindMoved      = "moved"
	kindGateway    = "gateway-claimed"
	kindMultiIP    = "multi-ip"
	kindConflict   = "conflict"
)

const (
	paramInterface = "interface"
	paramRecent    = "recent"
	paramWarnings  = "warnings"
	defaultRecent  = time.Hour
	leastRecent    = time.Minute
	mostRecent     = 7 * 24 * time.Hour
	noValue        = "-"
)

// finding is something a LAN audit noticed; alerts and warnings stay in the state as events.
type finding struct {
	At        time.Time `json:"at"`
	Severity  string    `json:"severity"`
	Kind      string    `json:"kind"`
	IP        string    `json:"ip,omitempty"`
	MAC       string    `json:"mac,omitempty"`
	Previous  string    `json:"previous,omitempty"`
	Interface string    `json:"interface,omitempty"`
	Where     string    `json:"where,omitempty"`
	Detail    string    `json:"detail,omitempty"`
}

// reportedFinding is a finding as a LAN audit reports it, with the problem it tells. The state keeps findings
// without it, so its file keeps its format.
type reportedFinding struct {
	finding

	Problem string `json:"problem"`
}

// settled sorts what a run found, alerts first, names the problem of each finding and counts the alerts and
// the warnings.
func settled(found []finding) ([]reportedFinding, int, int) {
	sortFindings(found)
	alerts, warnings := tally(found)
	reported := make([]reportedFinding, 0, len(found))

	for _, item := range found {
		reported = append(reported, reportedFinding{finding: item, Problem: problem(&item)})
	}

	return reported, alerts, warnings
}

// problem names what a finding tells so that the same problem has the same name from run to run, which lets
// monitoring follow it: it leaves out what changes while the problem lasts, such as which of two MAC
// addresses claimed an address first, the address a MAC address holding several is listed by, the port a
// flapping MAC address was last seen on, or the rates of a storm. A loop that moves many MAC addresses, or
// changes the spanning tree, is one problem of its switch.
func problem(item *finding) string {
	parts := []string{item.Kind}

	switch item.Kind {
	case kindChanged, kindFlipFlop, kindConflict:
		macs := []string{item.MAC, item.Previous}
		slices.Sort(macs)
		parts = append(parts, item.IP, macs[0], macs[1])
	case kindGateway, kindProbe, kindHostOffline:
		parts = append(parts, item.IP, item.MAC)
	case kindMultiIP, kindHostIP, kindNewDevice, kindSTPRoot, kindARPScan:
		// A root that took over is one problem whichever switches report it.
		parts = append(parts, item.MAC)
	case kindHostMAC, kindRogueDNS, kindNamePoison:
		// Any MAC address but the one of the host on its address is the same problem; a DNS server stays one
		// whether it answers or an offer announces it, and a poisoner whatever protocols it answers by and on
		// whichever interface; neither changes with whether the ARP table gives its MAC address.
		parts = append(parts, item.IP)
	case kindOwnFrames, kindFlood, kindHostBridge:
		parts = append(parts, item.Interface)
	case kindStorm:
		// A capture tells an ARP storm on an interface, loop-audit a broadcast storm on a switch port.
		parts = append(parts, item.Interface, item.Where)
	case kindReflection, kindSTPBroken, kindCrowdedPort, kindMACFlood:
		parts = append(parts, item.Where)
	case kindOwnMAC:
		parts = append(parts, item.MAC, item.Where)
	case kindMACFlap, kindTopology, kindSTPOff:
		// Where starts with the switch name, which holds no space.
		switchName, _, _ := strings.Cut(item.Where, " ")
		parts = append(parts, switchName)
	default:
		parts = append(parts, item.IP, item.MAC, item.Interface, item.Where)
	}

	return strings.Join(parts, "|")
}

// ownInterface is an interface of this host with a MAC address and IPv4 addresses.
type ownInterface struct {
	name, mac string
	addrs     []netip.Addr
	// nets are the networks of addrs, where arp-audit asks the hosts of lan.hosts by ARP.
	nets []netip.Prefix
}

// ownInterfaces lists the interfaces of this host that are up, are no loopback and have a MAC address and an
// IPv4 address.
func ownInterfaces() ([]ownInterface, error) {
	owned := []ownInterface{}

	all, err := net.Interfaces()
	if err != nil {
		return owned, fmt.Errorf("list interfaces: %w", err)
	}

	for index := range all {
		iface := &all[index]
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 || len(iface.HardwareAddr) != macOctets {
			continue
		}

		local := ownInterface{name: iface.Name, mac: iface.HardwareAddr.String(), addrs: nil, nets: nil}
		local.addrs, local.nets = ipv4Networks(iface)

		if len(local.addrs) > 0 {
			owned = append(owned, local)
		}
	}

	return owned, nil
}

// ipv4Networks lists the IPv4 addresses of iface and their networks.
func ipv4Networks(iface *net.Interface) ([]netip.Addr, []netip.Prefix) {
	var (
		addrs []netip.Addr
		nets  []netip.Prefix
	)

	addresses, err := iface.Addrs()
	if err != nil {
		return nil, nil
	}

	for _, address := range addresses {
		network, isIP := address.(*net.IPNet)
		if !isIP {
			continue
		}

		addr, isAddr := netip.AddrFromSlice(network.IP.To4())
		ones, _ := network.Mask.Size()

		if isAddr {
			addrs = append(addrs, addr)
			nets = append(nets, netip.PrefixFrom(addr, ones).Masked())
		}
	}

	return addrs, nets
}

// expectation is an entry of lan.expected: addresses that the MAC addresses may hold.
type expectation struct {
	macs     []string
	prefixes []netip.Prefix
}

// lanScope is what a LAN audit covers: the interfaces of this host it audits, the addresses and MAC addresses
// of this host, which no other device should claim, and the pairings the configuration expects.
type lanScope struct {
	interfaces map[string]bool
	own        map[netip.Addr]bool
	// nets are the networks of the interfaces audited.
	nets    []netip.Prefix
	ownMACs map[string]bool
	// ifaceMACs is the MAC address of each interface of this host.
	ifaceMACs map[string]string
	expected  []expectation
	recent    time.Duration
}

// scope reads the interfaces and recent parameters and the expected pairings of the configuration.
func (f *functions) scope(req *action.Request) (*lanScope, error) {
	recent, err := duration(req, paramRecent, defaultRecent, leastRecent, mostRecent)
	if err != nil {
		return nil, err
	}

	owned, err := f.own()
	if err != nil {
		return nil, err
	}

	scope := &lanScope{
		interfaces: map[string]bool{}, own: map[netip.Addr]bool{}, ownMACs: map[string]bool{},
		ifaceMACs: map[string]string{}, expected: nil, recent: recent, nets: nil,
	}
	asked := req.Args.Lines(paramInterface)

	for _, local := range owned {
		scope.ownMACs[local.mac] = true
		scope.ifaceMACs[local.name] = local.mac

		for _, addr := range local.addrs {
			scope.own[addr] = true
		}

		if len(asked) == 0 || slices.Contains(asked, local.name) {
			scope.interfaces[local.name] = true
			scope.nets = append(scope.nets, local.nets...)
		}
	}

	for _, name := range asked {
		if !scope.interfaces[name] {
			return nil, fmt.Errorf("%w: %s is not an interface of this host that is up with a MAC address and an "+
				"IPv4 address", action.ErrArguments, name)
		}
	}

	if len(scope.interfaces) == 0 {
		return nil, fmt.Errorf("%w with a MAC address and IPv4", errNoInterface)
	}

	err = scope.expect(req)
	if err != nil {
		return nil, err
	}

	return scope, nil
}

// expect reads lan.expected, which the configuration already validated.
func (s *lanScope) expect(req *action.Request) error {
	for index := range req.Config.Global.LAN.Expected {
		entry := &req.Config.Global.LAN.Expected[index]

		prefixes, err := entry.Prefixes()
		if err != nil {
			return err
		}

		macs, err := entry.MACAddresses()
		if err != nil {
			return err
		}

		s.expected = append(s.expected, expectation{macs: macs, prefixes: prefixes})
	}

	return nil
}

// expects reports whether the configuration expects mac to hold addr.
func (s *lanScope) expects(addr netip.Addr, mac string) bool {
	return slices.ContainsFunc(s.expected, func(entry expectation) bool {
		return slices.Contains(entry.macs, mac) &&
			slices.ContainsFunc(entry.prefixes, func(prefix netip.Prefix) bool { return prefix.Contains(addr) })
	})
}

// local reports whether addr is on a network of the interfaces audited, where ARP reaches it.
func (s *lanScope) local(addr netip.Addr) bool {
	return slices.ContainsFunc(s.nets, func(network netip.Prefix) bool { return network.Contains(addr) })
}

// names lists the interfaces the audit covers.
func (s *lanScope) names() string {
	names := make([]string, 0, len(s.interfaces))
	for name := range s.interfaces {
		names = append(names, name)
	}

	slices.Sort(names)

	return strings.Join(names, ", ")
}

func lanParams() []action.Param {
	return []action.Param{
		interfaceParam(),
		param(paramRecent, action.String, false, "How long an alert stays reported, and how recently an address "+
			"must have had its MAC address for a change to be an alert rather than a reassignment (default 1h, "+
			"1m to 168h)."),
	}
}

func interfaceParam() action.Param {
	return param(paramInterface, action.Lines, false, "Interfaces of this host to audit, one per line (default "+
		"every one that is up with a MAC address and an IPv4 address).")
}

func warningsParam() action.Param {
	return param(paramWarnings, action.Boolean, false, "With strict, fail on warnings too, not only on alerts.")
}

// duration returns the duration parameter name, fallback when absent, refusing values outside low..high.
func duration(req *action.Request, name string, fallback, low, high time.Duration) (time.Duration, error) {
	if !req.Args.Has(name) {
		return fallback, nil
	}

	value, err := time.ParseDuration(req.Args.String(name))
	if err != nil || value < low || value > high {
		return 0, fmt.Errorf("%w: %s must be a duration from %s to %s, such as 10m", action.ErrArguments, name,
			low, high)
	}

	return value, nil
}

// severityRank orders findings with the alerts first.
func severityRank(severity string) int {
	return slices.Index([]string{severityAlert, severityWarning, severityInfo}, severity)
}

func sortFindings(found []finding) {
	slices.SortStableFunc(found, func(left, right finding) int {
		return cmp.Or(severityRank(left.Severity)-severityRank(right.Severity), left.At.Compare(right.At),
			strings.Compare(left.Kind, right.Kind), addrOrder(left.IP, right.IP), strings.Compare(left.MAC, right.MAC),
			strings.Compare(left.Where, right.Where))
	})
}

// addrOrder compares two addresses by value, and text that is no address after them.
func addrOrder(left, right string) int {
	first, firstErr := netip.ParseAddr(left)
	second, secondErr := netip.ParseAddr(right)

	if firstErr != nil || secondErr != nil {
		return strings.Compare(left, right)
	}

	return first.Compare(second)
}

// tally counts the alerts and the warnings.
func tally(found []finding) (int, int) {
	var alerts, warnings int

	for _, item := range found {
		switch item.Severity {
		case severityAlert:
			alerts++
		case severityWarning:
			warnings++
		}
	}

	return alerts, warnings
}

// lanFindings is the error a strict run ends with: alerts, and warnings when asked.
func lanFindings(req *action.Request, alerts, warnings int) error {
	if !req.Args.Bool(paramWarnings) {
		return findings(req, alerts, "alerts")
	}

	return findings(req, alerts+warnings, fmt.Sprintf("alerts and warnings: %d alerts, %d warnings", alerts,
		warnings))
}

// printFindings writes the findings as a table, newest last within each severity.
func printFindings(req *action.Request, found []reportedFinding) error {
	if len(found) == 0 {
		req.Printf("no finding")

		return nil
	}

	rows := make([][]string, 0, 1+len(found))
	rows = append(
		rows,
		[]string{"SEVERITY", "KIND", "IP", headMAC, "PREVIOUS", headInterface, "WHERE", "SINCE", "DETAIL"},
	)

	for _, item := range found {
		rows = append(rows, []string{
			item.Severity, item.Kind, cmp.Or(item.IP, noValue), cmp.Or(item.MAC, noValue),
			cmp.Or(item.Previous, noValue), cmp.Or(item.Interface, noValue), cmp.Or(item.Where, noValue),
			localTime(item.At), cmp.Or(item.Detail, noValue),
		})
	}

	return uniform.PrintTable(req, rows)
}

// localTime writes a time as people read it here.
func localTime(at time.Time) string {
	//nolint:gosmopolitan // Operators read the times of the audits in the zone of this host.
	return at.In(time.Local).Format(time.DateTime)
}

// counted writes the closing line of a LAN audit.
func counted(req *action.Request, alerts, warnings int, where string) {
	req.Printf("%d alerts, %d warnings; state %s", alerts, warnings, where)
}
