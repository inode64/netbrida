package network

import (
	"cmp"
	"context"
	"errors"
	"fmt"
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
	// kindRogueGateway is a router lan.gateways does not list that a DHCP offer announces.
	kindRogueGateway = "rogue-gateway"
	// kindRoguePrefix is a server the lists allow that gives hosts an address or a prefix lan.prefixes does not
	// hold.
	kindRoguePrefix = "rogue-prefix"
)

const (
	// defaultOffers outlasts the 3 seconds dnsmasq, which many routers run, pings an address before it offers
	// it, answering nothing else meanwhile: neither the offer nor a DHCPv6 answer would come in time.
	defaultOffers   = 5 * time.Second
	leastOffers     = time.Second
	mostOffers      = 30 * time.Second
	serviceDHCP     = "dhcp"
	serviceDNS      = "dns"
	serviceRouter   = "ipv6-router"
	serviceDHCPv6   = "dhcpv6"
	serviceGateway  = "gateway"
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
		"that needs root or CAP_NET_RAW. The DNS servers the offers, the routers and the DHCPv6 servers announce "+
		"are checked against dns_servers, the routers the offers announce against gateways, and the addresses "+
		"and prefixes the servers allowed give hosts against prefixes. It sends a DNS query to every address of "+
		"the networks of those interfaces, up to /22 each, to find those that answer. "+
		"One that only refuses queries, a router that gives hosts no route, prefix or DNS server, and a DHCPv6 "+
		"server that offers nothing are warnings. Every server heard is listed; a list that is not configured "+
		"checks nothing, and one configured empty allows none. The alerts and warnings arp-watch made of the "+
		"DHCP servers and IPv6 routers it heard while it listened are reported too, for recent.",
		f.rogueAudit,
		slices.Concat(lanParams(), []action.Param{
			param(paramDuration, action.String, false, "How long to wait for DHCP offers (default 5s, 1s to 30s)."),
		}, reportParams(), []action.Param{warningsParam()})...,
	)
}

// rogueReport is the JSON object of rogue-audit.
type rogueReport struct {
	rogueServers
	lanReport
}

// rogueServers are the servers rogue-audit heard.
type rogueServers struct {
	Servers []server `json:"servers"`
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

func (f *functions) rogueAudit(ctx context.Context, req *action.Request) error {
	scope, err := f.scope(req)
	if err != nil {
		return err
	}

	wait, err := duration(req, paramDuration, defaultOffers, leastOffers, mostOffers)
	if err != nil {
		return err
	}

	lists, err := req.Config.Global.LAN.Servers()
	if err != nil {
		return err
	}

	notes := &noter{req: req, notes: []string{}}

	heard, err := f.offers(ctx, scope, wait, notes)
	if err != nil {
		return err
	}

	report, err := f.servers(ctx, scope, lists, heard, notes)
	if err != nil {
		return err
	}

	state, err := loadState(req.State())
	if err != nil {
		return err
	}

	report.withHeard(state.recentRogue(f.now(), scope))

	return report.finish(ctx, req, report, notes, func() error { return printServers(req, report.Servers) }, "")
}

// withHeard adds the alerts and warnings arp-watch made of the servers it heard within recent, but those the
// report already tells. An alert replaces a warning of the same problem.
func (r *rogueReport) withHeard(heard []finding) {
	found := make([]finding, 0, len(r.Findings)+len(heard))
	known, alerted := map[string]bool{}, map[string]bool{}

	for _, item := range heard {
		if item.Severity == severityAlert {
			alerted[problem(&item)] = true
		}
	}

	for _, item := range r.Findings {
		// A router that gave a route a minute ago and none now is the same problem, still an alert.
		if item.Severity != severityAlert && alerted[item.Problem] {
			continue
		}

		found = append(found, item.finding)
		known[item.Problem] = true
	}

	for _, item := range heard {
		if name := problem(&item); !known[name] && (item.Severity == severityAlert || !alerted[name]) {
			known[name] = true

			found = append(found, item)
		}
	}

	audit, at := r.audit, r.at
	r.lanReport = settled(found, r.Unanswered)
	r.audit, r.at = audit, at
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
) (*heardAnswers, error) {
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

	answers := &heardAnswers{offers: nil, ipv6: nil}

	for index, name := range names {
		if errors.Is(failures6[index], dhcpprobe.ErrNoIPv6) {
			notes.notef("%s: no IPv6 link-local address, so no IPv6 router or DHCPv6 server is asked", name)

			failures6[index] = nil
		} else if failures6[index] == nil {
			answers.ipv6 = append(answers.ipv6, heardIPv6{heard: heard6[index], iface: name})
		}

		for _, offer := range heard[index] {
			answers.offers = append(answers.offers, heardOffer{offer: offer, iface: name})
		}
	}

	err := errors.Join(slices.Concat(failures, failures6)...)
	if err != nil {
		return nil, err
	}

	return answers, nil
}

// heardAnswers is what the interfaces heard.
type heardAnswers struct {
	offers []heardOffer
	ipv6   []heardIPv6
}

// servers asks the networks audited for DNS and sorts the servers heard into those allowed and the others.
func (f *functions) servers(
	ctx context.Context, scope *lanScope, lists *config.ServerLists, heard *heardAnswers, notes *noter,
) (*rogueReport, error) {
	targets := dnsTargets(scope, notes)

	answers, err := f.dns(ctx, targets)
	if err != nil {
		return nil, err
	}

	// The ARP table now holds the MAC address of each address that answered on the networks of this host.
	held, err := heldBy(f.arp)
	if err != nil {
		return nil, err
	}

	now := f.now()
	dhcpServers, dhcpFound := dhcpFindings(lists, heard.offers, scope, held, now)
	dnsServers, dnsFound := dnsFindings(&lists.DNS, announcedDNS(heard), answers, held, now)
	gateways, gatewaysFound := gatewayFindings(&lists.Gateways, heard.offers, held, now)
	routers, routersFound := routerFindings(lists, heard.ipv6, now)
	dhcpv6, dhcpv6Found := dhcpv6Findings(lists, heard.ipv6, now)

	notes.notef("%s: %d DHCP offers, %d addresses asked for DNS, %d answered", scope.names(), len(heard.offers),
		len(targets), len(answers))
	notes.notef("%s: %d IPv6 router advertisements, %d DHCPv6 answers", scope.names(), len(routers), len(dhcpv6))

	for _, name := range lists.Unset {
		notes.notef("global.lan.%s is not set: those heard are listed, not checked", name)
	}

	return &rogueReport{
		Servers: orEmpty(slices.Concat(dhcpServers, dnsServers, gateways, routers, dhcpv6)),
		lanReport: f.settle("rogue-audit",
			slices.Concat(dhcpFound, dnsFound, gatewaysFound, routersFound, dhcpv6Found), nil),
	}, nil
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

// dhcpFindings lists the DHCP servers that made an offer and reports those lan.dhcp_servers does not allow,
// those that take the identifier of one it allows by address, and an address offered outside lan.prefixes.
func dhcpFindings(
	lists *config.ServerLists, offers []heardOffer, scope *lanScope, held map[netip.Addr]neighbour, now time.Time,
) ([]server, []finding) {
	list := &lists.DHCP
	servers := make([]server, 0, len(offers))

	var found []finding

	for _, heard := range offers {
		item := server{
			Service: serviceDHCP, IP: heard.offer.Server.String(), MAC: heard.offer.MAC, Interface: heard.iface,
			Status: status(list, heard.offer.Server, heard.offer.MAC), Detail: describeOffer(&heard.offer),
		}
		why := "not in lan.dhcp_servers: "

		if holder := impostor(list, &heard.offer, scope, held); item.Status == statusAllowed && holder != "" {
			item.Status, why = statusRogue, holder+": "
		}

		servers = append(servers, item)

		if item.Status == statusRogue {
			found = append(found, rogueFinding(kindRogueDHCP, &item, now, why, true))
		}

		// An acknowledgement of a client that only asks for its configuration gives no address.
		var outside []string
		if offered := heard.offer.Offered; !offered.IsUnspecified() && !lists.Prefixes.Allows(offered, "") {
			outside = append(outside, offered.String())
		}

		found = append(found, prefixFindings(&lists.Prefixes, &item, "offers", outside, now)...)
	}

	return servers, found
}

// prefixFindings reports what a server the lists do not take as rogue gives hosts outside lan.prefixes, when it
// is set: a rogue server's own alert already tells what it gives.
func prefixFindings(list *config.Allowed, item *server, verb string, outside []string, now time.Time) []finding {
	if !list.Set || item.Status == statusRogue || len(outside) == 0 {
		return nil
	}

	return []finding{{
		At: now, Severity: severityAlert, Kind: kindRoguePrefix, IP: item.IP, MAC: item.MAC, Previous: "",
		Interface: item.Interface, Where: "",
		Detail: verb + " " + strings.Join(outside, ", ") + ", outside lan.prefixes: " + item.Detail,
	}}
}

// impostor tells who holds the server identifier of an offer, this host or the MAC address its ARP table gives,
// when another sent the offer, unless list allows that one: the identifier comes from the server itself, so a
// rogue one may take that of an allowed server, or share its address, as home routers do. An offer a relay
// brings from another network has an identifier the table does not hold.
func impostor(
	list *config.Allowed, offer *dhcpprobe.Offer, scope *lanScope, held map[netip.Addr]neighbour,
) string {
	entry, known := held[offer.Server]

	switch {
	case slices.Contains(list.MACs, offer.MAC):
		return ""
	case scope.own[offer.Server] && !scope.ownMACs[offer.MAC]:
		return offer.Server.String() + " is an address of this host"
	case known && entry.mac != offer.MAC:
		return fmt.Sprintf("the ARP table of this host gives %s to %s", offer.Server, entry.mac)
	default:
		return ""
	}
}

// describeOffer tells what an offer gives a client.
func describeOffer(offer *dhcpprobe.Offer) string {
	parts := []string{"offers " + offer.Offered.String()}

	if len(offer.Routers) > 0 {
		parts = append(parts, "router "+joined(offer.Routers))
	}

	if len(offer.DNS) > 0 {
		parts = append(parts, "DNS "+joined(offer.DNS))
	}

	if offer.Source != offer.Server {
		parts = append(parts, "sent by "+offer.Source.String())
	}

	return strings.Join(parts, "; ")
}

// joined lists addresses or prefixes, separated by commas.
func joined[T fmt.Stringer](list []T) string {
	texts := make([]string, 0, len(list))
	for _, item := range list {
		texts = append(texts, item.String())
	}

	return strings.Join(texts, ", ")
}

// announcedDNS tells, by address, the servers that tell hosts to use a DNS server: DHCP offers, IPv6 routers
// and DHCPv6 servers.
func announcedDNS(heard *heardAnswers) map[netip.Addr][]string {
	announced := map[netip.Addr][]string{}

	tell := func(addrs []netip.Addr, by string, from netip.Addr, iface string) {
		for _, addr := range addrs {
			announced[addr] = append(announced[addr], "announced by "+by+" "+from.String()+" on "+iface)
		}
	}

	for _, item := range heard.offers {
		tell(item.offer.DNS, "DHCP server", item.offer.Server, item.iface)
	}

	for _, from := range heard.ipv6 {
		for _, router := range from.heard.Routers {
			tell(router.DNS, "IPv6 router", router.Source, from.iface)
		}

		for _, answer := range from.heard.Servers {
			tell(answer.DNS, "DHCPv6 server", answer.Source, from.iface)
		}
	}

	return announced
}

// dnsFindings lists the DNS servers that answered or that a server announces, and reports those list does not
// allow: as an alert when it answers or clients are told to use it, as a warning when it only refuses.
func dnsFindings(
	list *config.Allowed, announced map[netip.Addr][]string, answers map[netip.Addr]int,
	held map[netip.Addr]neighbour, now time.Time,
) ([]server, []finding) {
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

		// A server that only refuses gives clients nothing, unless an offer tells them to use it.
		if item.Status == statusRogue {
			found = append(found, rogueFinding(kindRogueDNS, &item, now, "not in lan.dns_servers: ",
				code != dnsRefused || len(told) > 0))
		}
	}

	return servers, found
}

// gatewayFindings lists the routers the DHCP offers announce and reports those lan.gateways does not allow.
func gatewayFindings(
	list *config.Allowed, offers []heardOffer, held map[netip.Addr]neighbour, now time.Time,
) ([]server, []finding) {
	announced := map[netip.Addr][]string{}

	for _, item := range offers {
		for _, addr := range item.offer.Routers {
			announced[addr] = append(announced[addr], "announced by DHCP server "+item.offer.Server.String()+" on "+
				item.iface)
		}
	}

	servers := make([]server, 0, len(announced))

	var found []finding

	for _, addr := range slices.SortedFunc(maps.Keys(announced), netip.Addr.Compare) {
		item := server{
			Service: serviceGateway, IP: addr.String(), MAC: held[addr].mac, Interface: held[addr].device,
			Status: status(list, addr, held[addr].mac),
			Detail: strings.Join(slices.Compact(slices.Sorted(slices.Values(announced[addr]))), "; "),
		}
		servers = append(servers, item)

		if item.Status == statusRogue {
			found = append(found, rogueFinding(kindRogueGateway, &item, now, "not in lan.gateways: ", true))
		}
	}

	return servers, found
}

// routerFindings lists the IPv6 routers that advertised themselves and reports those lan.ipv6_routers does not
// allow: as an alert when hosts would take a route, a prefix or a DNS server from it, as a warning otherwise.
// A prefix outside lan.prefixes that one it allows advertises is an alert too.
func routerFindings(lists *config.ServerLists, heard []heardIPv6, now time.Time) ([]server, []finding) {
	var (
		servers []server
		found   []finding
	)

	for _, from := range heard {
		for _, router := range from.heard.Routers {
			item := server{
				Service: serviceRouter, IP: router.Source.String(), MAC: router.MAC, Interface: from.iface,
				Status: status(&lists.Routers, router.Source, router.MAC), Detail: describeRouter(&router),
			}
			servers = append(servers, item)

			if item.Status == statusRogue {
				found = append(found, rogueFinding(kindRogueRouter, &item, now, "not in lan.ipv6_routers: ",
					router.Lifetime > 0 || len(router.Prefixes) > 0 || len(router.DNS) > 0))
			}

			var outside []string

			for _, prefix := range router.Prefixes {
				if !lists.Prefixes.Covers(prefix) {
					outside = append(outside, prefix.String())
				}
			}

			found = append(found, prefixFindings(&lists.Prefixes, &item, "advertises", outside, now)...)
		}
	}

	return servers, found
}

// dhcpv6Findings lists the DHCPv6 servers that answered and reports those lan.dhcpv6_servers does not allow: as
// an alert when it offers an address or a DNS server, as a warning otherwise. An address outside lan.prefixes
// that one it allows offers is an alert too.
func dhcpv6Findings(lists *config.ServerLists, heard []heardIPv6, now time.Time) ([]server, []finding) {
	var (
		servers []server
		found   []finding
	)

	for _, from := range heard {
		for _, answer := range from.heard.Servers {
			item := server{
				Service: serviceDHCPv6, IP: answer.Source.String(), MAC: answer.MAC, Interface: from.iface,
				Status: status(&lists.DHCPv6, answer.Source, answer.MAC), Detail: describeAdvertise(&answer),
			}
			servers = append(servers, item)

			if item.Status == statusRogue {
				found = append(found, rogueFinding(kindRogueDHCPv6, &item, now, "not in lan.dhcpv6_servers: ",
					len(answer.Offered) > 0 || len(answer.DNS) > 0))
			}

			var outside []string

			for _, addr := range answer.Offered {
				if !lists.Prefixes.Allows(addr, "") {
					outside = append(outside, addr.String())
				}
			}

			found = append(found, prefixFindings(&lists.Prefixes, &item, "offers", outside, now)...)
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
		parts = append(parts, "prefix "+joined(router.Prefixes))
	}

	if len(router.DNS) > 0 {
		parts = append(parts, "DNS "+joined(router.DNS))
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
	parts := []string{"offers " + cmp.Or(joined(answer.Offered), "no address")}

	if len(answer.DNS) > 0 {
		parts = append(parts, "DNS "+joined(answer.DNS))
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

func printServers(req *action.Request, servers []server) error {
	if len(servers) == 0 {
		req.Printf("no DHCP, DNS, DHCPv6 server or IPv6 router answered")

		return nil
	}

	rows := make([][]string, 0, 1+len(servers))
	rows = append(rows, []string{"SERVICE", "IP", headMAC, headInterface, "STATUS", "DETAIL"})

	for _, item := range servers {
		rows = append(rows, []string{
			item.Service, item.IP, cmp.Or(item.MAC, noValue), cmp.Or(item.Interface, noValue), item.Status,
			cmp.Or(item.Detail, noValue),
		})
	}

	return uniform.PrintTable(req, rows)
}
