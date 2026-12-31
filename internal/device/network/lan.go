package network

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/history"
)

// Severities of the findings of the LAN audits: an alert counts for strict, a warning only with warnings too,
// and info never.
const (
	severityAlert   = config.SeverityAlert
	severityWarning = config.SeverityWarning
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
	// kindReaddressed is a MAC address on an IPv4 address it never had while it had another within recent.
	kindReaddressed = "readdressed"
	// kindNoLease is an address of global.lan.dhcp_ranges a host uses without a lease of the DHCP server.
	kindNoLease = "no-lease"
)

const (
	paramInterface = "interface"
	paramRecent    = "recent"
	paramWarnings  = "warnings"
	paramStations  = "stations"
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

// The monitor and history consume the same report. The LAN state keeps findings without the problem key.
type reportedFinding = history.Finding

func (item *finding) reported() reportedFinding {
	return reportedFinding{
		At: item.At, Severity: item.Severity, Kind: item.Kind, IP: item.IP, MAC: item.MAC,
		Previous: item.Previous, Interface: item.Interface, Where: item.Where, Detail: item.Detail,
		Problem: problem(item),
	}
}

// lanReport starts the JSON object of every LAN audit: its notes, its findings, alerts first, the switches
// that did not answer and how many alerts and warnings it found.
type lanReport struct {
	// at is when the audit ran, and audit its name, which the history records the findings with.
	at       time.Time
	audit    string
	Notes    []string          `json:"notes"`
	Findings []reportedFinding `json:"findings"`
	// Unanswered are the switches that did not answer: what they would tell is missing from Findings.
	Unanswered []string `json:"unanswered,omitempty"`
	// Unchecked are the kinds of findings the run could not look for: that Findings has none proves nothing.
	Unchecked []string `json:"unchecked,omitempty"`
	Alerts    int      `json:"alerts"`
	Warnings  int      `json:"warnings"`
}

// settled sorts what a run found, alerts first, names the problem of each finding and counts the alerts and
// the warnings.
func settled(found []finding, unanswered []string) lanReport {
	reported := make([]reportedFinding, 0, len(found))
	for index := range found {
		reported = append(reported, found[index].reported())
	}

	report := lanReport{
		Notes: nil, Findings: reported, Unanswered: unanswered, Unchecked: nil, at: time.Time{}, audit: "",
		Alerts: 0, Warnings: 0,
	}
	report.summarize()

	return report
}

func (r *lanReport) summarize() {
	sortFindings(r.Findings)
	r.Alerts, r.Warnings = tally(r.Findings)
}

// settle is settled for a run of audit, now, as the history records it.
func (f *functions) settle(audit string, found []finding, unanswered []string) lanReport {
	report := settled(found, unanswered)
	report.audit, report.at = audit, f.now()

	return report
}

// record keeps the findings of the run in the history, with the secrets of the configuration masked. A history
// that cannot take them leaves a note rather than failing the audit.
func (r *lanReport) record(ctx context.Context, req *action.Request, notes *noter) {
	if r.audit == "" {
		return
	}

	// Mask the stored copy independently of the caller's access to device names.
	kept := slices.Clone(r.Findings)
	for index := range kept {
		kept[index].Rewrite(req.Masker.Mask)
	}

	err := history.Keep(ctx, req.Config, r.audit, kept, r.at)
	if err != nil {
		notes.notef("history: %s; this run is not recorded", req.Masker.Mask(err.Error()))
	}
}

// hideUnread leaves out the names of the switches the caller may not read, which the state keeps from runs with
// more access: where an address was, or was before.
func (r *lanReport) hideUnread(req *action.Request) {
	hide := req.HideUnread()

	for index := range r.Findings {
		r.Findings[index].Rewrite(hide)
	}
}

// finish writes whole, the report of an audit that starts with r, with the notes of the run: as JSON, or the
// tables of the audit, the findings and the totals, which name kept, the state file of the audit, when it keeps
// one. A strict run that found problems then fails.
func (r *lanReport) finish(
	ctx context.Context, req *action.Request, whole any, notes *noter, tables func() error, kept string,
) error {
	r.record(ctx, req, notes)
	r.Notes = notes.notes
	r.hideUnread(req)

	if req.Args.Bool(paramJSON) {
		err := uniform.PrintJSON(req, whole)
		if err != nil {
			return err
		}

		return lanFindings(req, r.Alerts, r.Warnings)
	}

	var err error
	if tables != nil {
		err = tables()
	}

	if err == nil {
		err = printFindings(req, r.Findings)
	}

	if err != nil {
		return err
	}

	if kept != "" {
		req.Printf("%d alerts, %d warnings; state %s", r.Alerts, r.Warnings, filepath.Join(req.State(), kept))
	} else {
		req.Printf("%d alerts, %d warnings", r.Alerts, r.Warnings)
	}

	return lanFindings(req, r.Alerts, r.Warnings)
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
	case kindGateway, kindProbe, kindHostOffline, kindHostPort, kindNoLease:
		// A host learned on another port is one problem whichever port that is.
		parts = append(parts, item.IP, item.MAC)
	case kindMultiIP, kindHostIP, kindNewDevice, kindSTPRoot, kindARPScan, kindReaddressed, kindNewStation:
		// A root that took over is one problem whichever switches report it.
		parts = append(parts, item.MAC)
	case kindHostMAC, kindRogueDNS, kindRogueGateway, kindNamePoison, kindCanary:
		// Any MAC address but the one of the host on its address is the same problem; a DNS server stays one
		// whether it answers or a server announces it, a gateway whichever offers announce it, and a poisoner
		// whatever protocols it answers by and on
		// whichever interface, and a host that connects to the canary whatever ports it tries; neither changes
		// with whether the ARP table gives its MAC address.
		parts = append(parts, item.IP)
	case kindOwnFrames, kindFlood, kindHostBridge:
		parts = append(parts, item.Interface)
	case kindStorm:
		// A capture tells an ARP storm on an interface, loop-audit a broadcast storm on a switch port.
		parts = append(parts, item.Interface, item.Where)
	case kindReflection, kindMulticast, kindSTPBroken, kindCrowdedPort, kindMACFlood, kindFactory, kindSSHKey,
		kindCertificate, kindTelnetOpen, kindHTTPOpen, kindNoDHCPSnooping, kindNoARPInspection, kindNoBPDUGuard,
		kindNoStormControl, kindManagementOpen, kindManagementWide, kindUniFiOffline, kindUniFiUpdate:
		// Where is the port of a switch, or the device of management-audit or unifi-audit or the switch of hardening-audit,
		// which a new address does not change.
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
	// addrs are its IPv4 addresses, then its IPv6 ones.
	addrs []netip.Addr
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
			local.addrs = append(local.addrs, ipv6Addresses(iface)...)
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

// ipv6Addresses lists the IPv6 addresses of iface, link-local ones too, which no other device should claim.
func ipv6Addresses(iface *net.Interface) []netip.Addr {
	var addrs []netip.Addr

	addresses, err := iface.Addrs()
	if err != nil {
		return nil
	}

	for _, address := range addresses {
		network, isIP := address.(*net.IPNet)
		if !isIP || network.IP.To4() != nil {
			continue
		}

		if addr, isAddr := netip.AddrFromSlice(network.IP); isAddr {
			addrs = append(addrs, addr)
		}
	}

	return addrs
}

// expectation is an entry of lan.expected: addresses that the MAC addresses may hold.
type expectation struct {
	macs     []string
	prefixes []netip.Prefix
}

// lanScope is what a LAN audit covers: the interfaces of this host it audits, the addresses and MAC addresses
// of this host, which no other device should claim (owns), and the pairings the configuration expects.
type lanScope struct {
	interfaces map[string]bool
	own        map[netip.Addr]bool
	ownMACs    map[string]bool
	// ifaceMACs is the MAC address of each interface of this host.
	ifaceMACs map[string]string
	// known tells the hosts that are never new stations.
	known func(ip, mac string) bool
	// nets are the networks of the interfaces audited.
	nets     []netip.Prefix
	expected []expectation
	// exempt are the hosts of global.lan.change_exempt.
	exempt config.Allowed
	recent time.Duration
}

// scope reads the interfaces and recent parameters and the expected pairings of the configuration.
func (f *functions) scope(req *action.Request) (*lanScope, error) {
	recent, err := recentWindow(req)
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
		exempt: config.Allowed{MACs: nil, Prefixes: nil, Set: false}, known: nil,
	}
	asked := req.Args.Lines(paramInterface)

	for _, local := range owned {
		scope.ownMACs[local.mac] = true
		scope.ifaceMACs[local.name] = local.mac

		for _, addr := range local.addrs {
			scope.own[onLink(addr, local.name)] = true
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

	err = scope.lists(&req.Config.Global.LAN)
	if err != nil {
		return nil, err
	}

	return scope, nil
}

// lists reads global.lan.change_exempt and the hosts the configuration knows, which are never new stations.
func (s *lanScope) lists(lan *config.LAN) error {
	var err error

	s.exempt, err = lan.ExemptChanges()
	if err != nil {
		return fmt.Errorf("lan change_exempt: %w", err)
	}

	s.known, err = knownByConfig(lan, s)

	return err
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

// onLink is addr with the interface as its zone when it is an IPv6 link-local address: each link has its own, so
// the routers of two LANs may both be fe80::1.
func onLink(addr netip.Addr, iface string) netip.Addr {
	if !addr.IsLinkLocalUnicast() {
		return addr
	}

	return addr.WithZone(iface)
}

// owns reports whether addr, seen on the interface, is an address of this host.
func (s *lanScope) owns(addr netip.Addr, iface string) bool {
	return s.own[onLink(addr, iface)]
}

// expects reports whether the configuration expects mac to hold addr.
func (s *lanScope) expects(addr netip.Addr, mac string) bool {
	return slices.ContainsFunc(s.expected, func(entry expectation) bool {
		return slices.Contains(entry.macs, mac) &&
			slices.ContainsFunc(entry.prefixes, func(prefix netip.Prefix) bool { return prefix.Contains(addr) })
	})
}

// exempts reports whether global.lan.change_exempt lists addr or one of macs, whose changes of pairing are no
// finding.
func (s *lanScope) exempts(addr netip.Addr, macs ...string) bool {
	return s.exempt.Allows(addr, "") ||
		slices.ContainsFunc(macs, func(mac string) bool { return mac != "" && slices.Contains(s.exempt.MACs, mac) })
}

// changeKind tells the findings global.lan.change_exempt leaves out: an address taking another MAC address,
// and a MAC address taking another address or holding several.
func changeKind(kind string) bool {
	switch kind {
	case kindChanged, kindReassigned, kindFlipFlop, kindConflict, kindReaddressed, kindMultiIP:
		return true
	default:
		return false
	}
}

// located tells the findings about a MAC address whose switch port a run that does not read the switches,
// as arp-watch, leaves to be filled from what earlier runs or the switches tell. Their problem leaves the port
// out, so monitoring follows one problem with or without it.
func located(kind string) bool {
	switch kind {
	case kindChanged, kindFlipFlop, kindConflict, kindGateway, kindProbe, kindMultiIP, kindARPScan,
		kindReaddressed, kindNoLease:
		return true
	default:
		return false
	}
}

// locate gives the findings of located kinds without a switch port the one place tells for their MAC address.
func locate(found []finding, place func(mac string) string) {
	for index := range found {
		item := &found[index]
		if item.Where == "" && item.MAC != "" && located(item.Kind) {
			item.Where = place(item.MAC)
		}
	}
}

// local reports whether addr is on a network of the interfaces audited, where ARP reaches it.
func (s *lanScope) local(addr netip.Addr) bool {
	return slices.ContainsFunc(s.nets, func(network netip.Prefix) bool { return network.Contains(addr) })
}

// names lists the interfaces the audit covers.
func (s *lanScope) names() string {
	return strings.Join(slices.Sorted(maps.Keys(s.interfaces)), ", ")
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

func recentWindow(req *action.Request) (time.Duration, error) {
	return duration(req, paramRecent, defaultRecent, leastRecent, mostRecent)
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

// sortFindings orders findings with the alerts first, then by when.
func sortFindings(found []reportedFinding) {
	slices.SortStableFunc(found, func(left, right reportedFinding) int {
		return cmp.Or(config.SeverityRank(right.Severity)-config.SeverityRank(left.Severity), left.At.Compare(right.At),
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
func tally(found []reportedFinding) (int, int) {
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
		[]string{"SEVERITY", "KIND", "IP", headMAC, "PREVIOUS", headInterface, headWhere, "SINCE", "DETAIL"},
	)

	for _, item := range found {
		// What a device or its configuration shows now has no time it started at.
		since := noValue
		if !item.At.IsZero() {
			since = uniform.LocalTime(item.At)
		}

		rows = append(rows, []string{
			item.Severity, item.Kind, cmp.Or(item.IP, noValue), cmp.Or(item.MAC, noValue),
			cmp.Or(item.Previous, noValue), cmp.Or(item.Interface, noValue), cmp.Or(item.Where, noValue),
			since, cmp.Or(item.Detail, noValue),
		})
	}

	return uniform.PrintTable(req, rows)
}
