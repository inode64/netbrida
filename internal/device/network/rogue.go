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
	// kindRogueRouter is a router lan.ipv6_routers does not list that advertised itself.
	kindRogueRouter = "rogue-router"
	// kindRogueDHCPv6 is a DHCPv6 server lan.dhcpv6_servers does not list that answered a solicit.
	kindRogueDHCPv6 = "rogue-dhcpv6"
)

const (
	defaultOffers   = 3 * time.Second
	leastOffers     = time.Second
	mostOffers      = 30 * time.Second
	serviceDHCP     = "dhcp"
	serviceDNS      = "dns"
	serviceRouter   = "ipv6-router"
	serviceDHCPv6   = "dhcpv6"
	statusAllowed   = "allowed"
	statusRogue     = "rogue"
	statusUnchecked = "unchecked"
)

func (f *functions) rogueAuditSpec() *action.Spec {
	return spec("rogue-audit", "Look for DHCP and DNS servers, IPv6 routers and DHCPv6 servers that "+
		"global.lan.dhcp_servers, dns_servers, ipv6_routers and dhcpv6_servers do not list, and report them as "+
		"alerts. On each interface it audits it broadcasts a DHCP discover from the MAC address of the "+
		"interface, as a client looking for an address does, and from its IPv6 link-local address a router "+
		"solicitation and a DHCPv6 solicit, and reads the answers for duration, without requesting any address; "+
		"that needs root or CAP_NET_RAW. The DNS servers the offers announce are checked, and it sends a DNS "+
		"query to every address of the networks of those interfaces, up to /22 each, to find those that answer. "+
		"One that only refuses queries, a router that gives hosts no route, prefix or DNS server, and a DHCPv6 "+
		"server that offers nothing are warnings. Every server heard is listed; a list that is not configured "+
		"checks nothing, and one configured empty allows none.",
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

// heardIPv6 is what an interface heard from IPv6 routers and DHCPv6 servers.
type heardIPv6 struct {
	heard *dhcpprobe.Heard
	iface string
}

// allowedServers are the servers the configuration allows.
type allowedServers struct{ dhcp, dns, routers, dhcpv6 config.Allowed }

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

	offers, ipv6, err := f.offers(ctx, scope, wait, notes)
	if err != nil {
		return err
	}

	report, err := f.servers(ctx, scope, lists, &heardAnswers{offers: offers, ipv6: ipv6}, notes)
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

// allowed reads the lists of the servers the configuration allows, which it already validated.
func allowed(lan *config.LAN) (*allowedServers, error) {
	dhcp, dhcpErr := lan.AllowedDHCP()
	dns, dnsErr := lan.AllowedDNS()
	routers, routersErr := lan.AllowedRouters()
	dhcpv6, dhcpv6Err := lan.AllowedDHCPv6()

	err := errors.Join(dhcpErr, dnsErr, routersErr, dhcpv6Err)
	if err != nil {
		return nil, err
	}

	return &allowedServers{dhcp: dhcp, dns: dns, routers: routers, dhcpv6: dhcpv6}, nil
}

// status tells whether list allows the server of address addr and MAC address mac.
func status(list *config.Allowed, addr netip.Addr, mac string) string {
	switch {
	case !list.Set:
		return statusUnchecked
	case list.Allows(addr, mac):
		return statusAllowed
	default:
		return statusRogue
	}
}

// offers broadcasts a DHCP discover and asks the IPv6 routers and DHCPv6 servers on every interface audited at
// once, and returns what each heard. An interface without an IPv6 link-local address is asked for DHCP only.
func (f *functions) offers(
	ctx context.Context, scope *lanScope, wait time.Duration, notes *noter,
) ([]heardOffer, []heardIPv6, error) {
	names := slices.Sorted(maps.Keys(scope.interfaces))
	heard := make([][]dhcpprobe.Offer, len(names))
	heard6 := make([]*dhcpprobe.Heard, len(names))
	failures, failures6 := make([]error, len(names)), make([]error, len(names))

	var group sync.WaitGroup

	for index, name := range names {
		group.Go(func() { heard[index], failures[index] = f.dhcp(ctx, name, wait) })
		group.Go(func() { heard6[index], failures6[index] = f.ipv6(ctx, name, wait) })
	}

	group.Wait()

	var (
		offers []heardOffer
		ipv6   []heardIPv6
	)

	for index, name := range names {
		if errors.Is(failures6[index], dhcpprobe.ErrNoIPv6) {
			notes.notef("%s: no IPv6 link-local address, so no IPv6 router or DHCPv6 server is asked", name)

			failures6[index] = nil
		} else if failures6[index] == nil {
			ipv6 = append(ipv6, heardIPv6{heard: heard6[index], iface: name})
		}

		for _, offer := range heard[index] {
			offers = append(offers, heardOffer{offer: offer, iface: name})
		}
	}

	err := errors.Join(slices.Concat(failures, failures6)...)
	if err != nil {
		return nil, nil, err
	}

	return offers, ipv6, nil
}

// heardAnswers is what the interfaces heard.
type heardAnswers struct {
	offers []heardOffer
	ipv6   []heardIPv6
}

// servers asks the networks audited for DNS and sorts the servers heard into those allowed and the others.
func (f *functions) servers(
	ctx context.Context, scope *lanScope, lists *allowedServers, heard *heardAnswers, notes *noter,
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
	dhcpServers, dhcpFound := dhcpFindings(&lists.dhcp, heard.offers, now)
	dnsServers, dnsFound := dnsFindings(&lists.dns, heard.offers, answers, entries, now)
	routers, routersFound := routerFindings(&lists.routers, heard.ipv6, now)
	dhcpv6, dhcpv6Found := dhcpv6Findings(&lists.dhcpv6, heard.ipv6, now)

	notes.notef("%s: %d DHCP offers, %d addresses asked for DNS, %d answered", scope.names(), len(heard.offers),
		len(targets), len(answers))
	notes.notef("%s: %d IPv6 router advertisements, %d DHCPv6 answers", scope.names(), len(routers), len(dhcpv6))

	for _, list := range []struct {
		name string
		set  bool
	}{
		{"dhcp_servers", lists.dhcp.Set},
		{"dns_servers", lists.dns.Set},
		{"ipv6_routers", lists.routers.Set},
		{"dhcpv6_servers", lists.dhcpv6.Set},
	} {
		if !list.set {
			notes.notef("global.lan.%s is not set: those heard are listed, not checked", list.name)
		}
	}

	report := &rogueReport{
		Notes: nil, Servers: slices.Concat(dhcpServers, dnsServers, routers, dhcpv6), Findings: nil, Alerts: 0,
		Warnings: 0,
	}
	report.Findings, report.Alerts, report.Warnings = settled(slices.Concat(dhcpFound, dnsFound, routersFound,
		dhcpv6Found))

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
func dhcpFindings(list *config.Allowed, offers []heardOffer, now time.Time) ([]server, []finding) {
	servers := make([]server, 0, len(offers))

	var found []finding

	for _, heard := range offers {
		item := server{
			Service: serviceDHCP, IP: heard.offer.Server.String(), MAC: heard.offer.MAC, Interface: heard.iface,
			Status: status(list, heard.offer.Server, heard.offer.MAC), Detail: describeOffer(&heard.offer),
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
	list *config.Allowed, offers []heardOffer, answers map[netip.Addr]int, entries []neighbour, now time.Time,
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
			Status: status(list, addr, held[addr].mac),
			Detail: strings.Join(slices.Concat(answer(answered, code), told), "; "),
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

// routerFindings lists the IPv6 routers that advertised themselves and reports those list does not allow: as an
// alert when hosts would take a route, a prefix or a DNS server from it, as a warning otherwise.
func routerFindings(list *config.Allowed, heard []heardIPv6, now time.Time) ([]server, []finding) {
	var (
		servers []server
		found   []finding
	)

	for _, from := range heard {
		for _, router := range from.heard.Routers {
			item := server{
				Service: serviceRouter, IP: router.Source.String(), MAC: router.MAC, Interface: from.iface,
				Status: status(list, router.Source, router.MAC), Detail: describeRouter(&router),
			}
			servers = append(servers, item)

			if item.Status == statusRogue {
				found = append(found, rogueFinding(kindRogueRouter, &item, now, "not in lan.ipv6_routers: ",
					router.Lifetime > 0 || len(router.Prefixes) > 0 || len(router.DNS) > 0))
			}
		}
	}

	return servers, found
}

// dhcpv6Findings lists the DHCPv6 servers that answered and reports those list does not allow: as an alert
// when it offers an address or a DNS server, as a warning otherwise.
func dhcpv6Findings(list *config.Allowed, heard []heardIPv6, now time.Time) ([]server, []finding) {
	var (
		servers []server
		found   []finding
	)

	for _, from := range heard {
		for _, answer := range from.heard.Servers {
			item := server{
				Service: serviceDHCPv6, IP: answer.Source.String(), MAC: answer.MAC, Interface: from.iface,
				Status: status(list, answer.Source, answer.MAC), Detail: describeAdvertise(&answer),
			}
			servers = append(servers, item)

			if item.Status == statusRogue {
				found = append(found, rogueFinding(kindRogueDHCPv6, &item, now, "not in lan.dhcpv6_servers: ",
					len(answer.Offered) > 0 || len(answer.DNS) > 0))
			}
		}
	}

	return servers, found
}

// rogueFinding reports a server a list does not allow, as an alert when it gives hosts something.
func rogueFinding(kind string, item *server, now time.Time, why string, gives bool) finding {
	severity := severityWarning
	if gives {
		severity = severityAlert
	}

	return finding{
		At: now, Severity: severity, Kind: kind, IP: item.IP, MAC: item.MAC, Previous: "", Interface: item.Interface,
		Where: "", Detail: why + item.Detail,
	}
}

// describeRouter tells what a router advertisement gives hosts.
func describeRouter(router *dhcpprobe.Router) string {
	parts := []string{"no default route"}
	if router.Lifetime > 0 {
		parts[0] = "default router for " + router.Lifetime.String()
	}

	if len(router.Prefixes) > 0 {
		texts := make([]string, 0, len(router.Prefixes))
		for _, prefix := range router.Prefixes {
			texts = append(texts, prefix.String())
		}

		parts = append(parts, "prefix "+strings.Join(texts, ", "))
	}

	if len(router.DNS) > 0 {
		parts = append(parts, "DNS "+joinAddrs(router.DNS))
	}

	switch {
	case router.Managed:
		parts = append(parts, "addresses by DHCPv6")
	case router.Other:
		parts = append(parts, "other configuration by DHCPv6")
	}

	return strings.Join(parts, "; ")
}

// describeAdvertise tells what a DHCPv6 server offers.
func describeAdvertise(answer *dhcpprobe.Advertise) string {
	parts := []string{"offers " + cmp.Or(joinAddrs(answer.Offered), "no address")}

	if len(answer.DNS) > 0 {
		parts = append(parts, "DNS "+joinAddrs(answer.DNS))
	}

	return strings.Join(parts, "; ")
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
