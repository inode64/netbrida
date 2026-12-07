package network

import (
	"cmp"
	"context"
	"errors"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/transport/dhcpprobe"
)

// Kinds of the findings of rogue-audit.
const (
	// kindRogueDHCP is a DHCP server lan.dhcp_servers does not list that offered an address.
	kindRogueDHCP = "rogue-dhcp"
	// kindRogueDNS is a DNS server lan.dns_servers does not list that answers, or that an offer announces.
	kindRogueDNS = "rogue-dns"
)

const (
	defaultOffers   = 3 * time.Second
	leastOffers     = time.Second
	mostOffers      = 30 * time.Second
	serviceDHCP     = "dhcp"
	serviceDNS      = "dns"
	statusAllowed   = "allowed"
	statusRogue     = "rogue"
	statusUnchecked = "unchecked"
)

func (f *functions) rogueAuditSpec() *action.Spec {
	return spec("rogue-audit", "Look for DHCP and DNS servers that global.lan.dhcp_servers and "+
		"global.lan.dns_servers do not list, and report them as alerts. On each interface it audits it "+
		"broadcasts a DHCP discover from the MAC address of the interface, as a client looking for an address "+
		"does, and reads the offers for duration, without requesting any; that needs root or CAP_NET_RAW. The "+
		"DNS servers the offers announce are checked, and it sends a DNS query to every address of the "+
		"networks of those interfaces, up to /22 each, to find those that answer; one that only refuses "+
		"queries is a warning. Every server heard is listed; with no list configured, the servers of that "+
		"service are listed but not checked. IPv4 only.",
		f.rogueAudit,
		slices.Concat([]action.Param{
			interfaceParam(),
			param(paramDuration, action.String, false, "How long to wait for DHCP offers (default 3s, 1s to 30s)."),
		}, reportParams(), []action.Param{warningsParam()})...,
	)
}

// rogueReport is the JSON object of rogue-audit.
type rogueReport struct {
	Notes    []string          `json:"notes"`
	Servers  []server          `json:"servers"`
	Findings []reportedFinding `json:"findings"`
	Alerts   int               `json:"alerts"`
	Warnings int               `json:"warnings"`
}

// server is a DHCP or DNS server rogue-audit heard.
type server struct {
	Service   string `json:"service"`
	IP        string `json:"ip"`
	MAC       string `json:"mac,omitempty"`
	Interface string `json:"interface,omitempty"`
	// Status is allowed, rogue, or unchecked when the configuration lists no server of its service.
	Status string `json:"status"`
	Detail string `json:"detail,omitempty"`
}

// heardOffer is an offer and the interface it came in on.
type heardOffer struct {
	iface string
	offer dhcpprobe.Offer
}

// allowedServers are the servers the configuration allows; an empty list checks nothing.
type allowedServers struct{ dhcp, dns []netip.Prefix }

func (f *functions) rogueAudit(ctx context.Context, req *action.Request) error {
	scope, err := f.scope(req)
	if err != nil {
		return err
	}

	wait, err := duration(req, paramDuration, defaultOffers, leastOffers, mostOffers)
	if err != nil {
		return err
	}

	lists, err := allowed(&req.Config.Global.LAN)
	if err != nil {
		return err
	}

	notes := &noter{req: req, notes: []string{}}

	offers, err := f.offers(ctx, scope, wait)
	if err != nil {
		return err
	}

	report, err := f.servers(ctx, scope, lists, offers, notes)
	if err != nil {
		return err
	}

	report.Notes = notes.notes

	err = printRogueReport(req, report)
	if err != nil {
		return err
	}

	return lanFindings(req, report.Alerts, report.Warnings)
}

// allowed reads lan.dhcp_servers and lan.dns_servers, which the configuration already validated.
func allowed(lan *config.LAN) (*allowedServers, error) {
	dhcp, err := lan.AllowedDHCP()
	if err != nil {
		return nil, err
	}

	dns, err := lan.AllowedDNS()
	if err != nil {
		return nil, err
	}

	return &allowedServers{dhcp: dhcp, dns: dns}, nil
}

// status tells whether list allows addr.
func status(list []netip.Prefix, addr netip.Addr) string {
	switch {
	case len(list) == 0:
		return statusUnchecked
	case slices.ContainsFunc(list, func(prefix netip.Prefix) bool { return prefix.Contains(addr) }):
		return statusAllowed
	default:
		return statusRogue
	}
}

// offers broadcasts a DHCP discover on every interface audited at once and returns the offers each heard.
func (f *functions) offers(ctx context.Context, scope *lanScope, wait time.Duration) ([]heardOffer, error) {
	names := slices.Sorted(maps.Keys(scope.interfaces))
	heard := make([][]dhcpprobe.Offer, len(names))
	failures := make([]error, len(names))

	var group sync.WaitGroup

	for index, name := range names {
		group.Go(func() { heard[index], failures[index] = f.dhcp(ctx, name, wait) })
	}

	group.Wait()

	err := errors.Join(failures...)
	if err != nil {
		return nil, err
	}

	var offers []heardOffer

	for index, name := range names {
		for _, offer := range heard[index] {
			offers = append(offers, heardOffer{offer: offer, iface: name})
		}
	}

	return offers, nil
}

// servers asks the networks audited for DNS and sorts the servers heard into those allowed and the others.
func (f *functions) servers(
	ctx context.Context, scope *lanScope, lists *allowedServers, offers []heardOffer, notes *noter,
) (*rogueReport, error) {
	targets := dnsTargets(scope, notes)

	answers, err := f.dns(ctx, targets)
	if err != nil {
		return nil, err
	}

	// The ARP table now holds the MAC address of each address that answered on the networks of this host.
	entries, err := neighbours(f.arp)
	if err != nil {
		return nil, err
	}

	now := f.now()
	dhcpServers, dhcpFound := dhcpFindings(lists.dhcp, offers, now)
	dnsServers, dnsFound := dnsFindings(lists.dns, offers, answers, entries, now)

	notes.notef("%s: %d DHCP offers, %d addresses asked for DNS, %d answered", scope.names(), len(offers),
		len(targets), len(answers))

	for service, list := range map[string][]netip.Prefix{"dhcp_servers": lists.dhcp, "dns_servers": lists.dns} {
		if len(list) == 0 {
			notes.notef("global.lan.%s is not set: those servers are listed, not checked", service)
		}
	}

	report := &rogueReport{
		Notes: nil, Servers: slices.Concat(dhcpServers, dnsServers), Findings: nil, Alerts: 0, Warnings: 0,
	}
	report.Findings, report.Alerts, report.Warnings = settled(slices.Concat(dhcpFound, dnsFound))

	return report, nil
}

// dnsTargets are the addresses of the networks audited: not of those larger than /22, which a note names, and
// no more than a sweep asks.
func dnsTargets(scope *lanScope, notes *noter) []netip.Addr {
	var targets []netip.Addr

	for _, network := range scope.nets {
		if network.Bits() < smallestPrefix {
			notes.notef("%s: larger than /%d, its addresses are not asked for DNS", network, smallestPrefix)

			continue
		}

		// A network of an interface is always a valid prefix of at most 1024 addresses.
		list, _ := addresses([]string{network.String()}) //nolint:errcheck // See above.
		targets = append(targets, list...)
	}

	slices.SortFunc(targets, netip.Addr.Compare)
	targets = slices.Compact(targets)

	if len(targets) > maxAddresses {
		notes.notef("only the first %d of %d addresses are asked for DNS", maxAddresses, len(targets))

		targets = targets[:maxAddresses]
	}

	return targets
}

// dhcpFindings lists the DHCP servers that made an offer and reports those list does not allow.
func dhcpFindings(list []netip.Prefix, offers []heardOffer, now time.Time) ([]server, []finding) {
	servers := make([]server, 0, len(offers))

	var found []finding

	for _, heard := range offers {
		item := server{
			Service: serviceDHCP, IP: heard.offer.Server.String(), MAC: heard.offer.MAC, Interface: heard.iface,
			Status: status(list, heard.offer.Server), Detail: describeOffer(&heard.offer),
		}
		servers = append(servers, item)

		if item.Status == statusRogue {
			found = append(found, finding{
				At: now, Severity: severityAlert, Kind: kindRogueDHCP, IP: item.IP, MAC: item.MAC, Previous: "",
				Interface: item.Interface, Where: "", Detail: "not in lan.dhcp_servers: " + item.Detail,
			})
		}
	}

	return servers, found
}

// describeOffer tells what an offer gives a client.
func describeOffer(offer *dhcpprobe.Offer) string {
	parts := []string{"offers " + offer.Offered.String()}

	if len(offer.Routers) > 0 {
		parts = append(parts, "router "+joinAddrs(offer.Routers))
	}

	if len(offer.DNS) > 0 {
		parts = append(parts, "DNS "+joinAddrs(offer.DNS))
	}

	if offer.Source != offer.Server {
		parts = append(parts, "sent by "+offer.Source.String())
	}

	return strings.Join(parts, "; ")
}

func joinAddrs(list []netip.Addr) string {
	texts := make([]string, 0, len(list))
	for _, addr := range list {
		texts = append(texts, addr.String())
	}

	return strings.Join(texts, ", ")
}

// dnsFindings lists the DNS servers that answered or that an offer announces, and reports those list does not
// allow: as an alert when it answers or clients are told to use it, as a warning when it only refuses.
func dnsFindings(
	list []netip.Prefix, offers []heardOffer, answers map[netip.Addr]int, entries []neighbour, now time.Time,
) ([]server, []finding) {
	announced := map[netip.Addr][]string{}

	for _, heard := range offers {
		for _, addr := range heard.offer.DNS {
			announced[addr] = append(announced[addr], "announced by DHCP server "+heard.offer.Server.String()+
				" on "+heard.iface)
		}
	}

	held := map[netip.Addr]neighbour{}
	for _, entry := range entries {
		held[entry.ip] = entry
	}

	addrs := slices.Concat(slices.Collect(maps.Keys(answers)), slices.Collect(maps.Keys(announced)))
	slices.SortFunc(addrs, netip.Addr.Compare)

	servers := make([]server, 0, len(addrs))

	var found []finding

	for _, addr := range slices.Compact(addrs) {
		code, answered := answers[addr]
		told := slices.Compact(slices.Sorted(slices.Values(announced[addr])))
		item := server{
			Service: serviceDNS, IP: addr.String(), MAC: held[addr].mac, Interface: held[addr].device,
			Status: status(list, addr), Detail: strings.Join(slices.Concat(answer(answered, code), told), "; "),
		}
		servers = append(servers, item)

		if item.Status != statusRogue {
			continue
		}

		severity := severityAlert
		if code == dnsRefused && len(told) == 0 {
			severity = severityWarning
		}

		found = append(found, finding{
			At: now, Severity: severity, Kind: kindRogueDNS, IP: item.IP, MAC: item.MAC, Previous: "",
			Interface: item.Interface, Where: "", Detail: "not in lan.dns_servers: " + item.Detail,
		})
	}

	return servers, found
}

// answer tells how an address answered a DNS query, if it did.
func answer(answered bool, code int) []string {
	switch {
	case !answered:
		return nil
	case code == dnsRefused:
		return []string{"refuses DNS queries"}
	default:
		return []string{"answers DNS queries"}
	}
}

func printRogueReport(req *action.Request, report *rogueReport) error {
	if req.Args.Bool(paramJSON) {
		return writeJSON(req, report)
	}

	if len(report.Servers) == 0 {
		req.Printf("no DHCP or DNS server answered")
	} else {
		rows := make([][]string, 0, 1+len(report.Servers))
		rows = append(rows, []string{"SERVICE", "IP", headMAC, headInterface, "STATUS", "DETAIL"})

		for _, item := range report.Servers {
			rows = append(rows, []string{
				item.Service, item.IP, cmp.Or(item.MAC, noValue), cmp.Or(item.Interface, noValue), item.Status,
				cmp.Or(item.Detail, noValue),
			})
		}

		err := uniform.PrintTable(req, rows)
		if err != nil {
			return err
		}
	}

	err := printFindings(req, report.Findings)
	if err != nil {
		return err
	}

	req.Printf("%d alerts, %d warnings", report.Alerts, report.Warnings)

	return nil
}
