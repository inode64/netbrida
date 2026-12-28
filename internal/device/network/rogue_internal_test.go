package network

import (
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/hostlookup/dnsfake"
	"github.com/inode64/netbrida/internal/sleep"
	"github.com/inode64/netbrida/internal/transport/dhcpprobe"
)

// The DHCP server and the two resolvers of the LAN, its IPv6 router and no DHCPv6 server.
const (
	serversConfig = `global:
  user: admin
  lan:
    dhcp_servers: [192.0.2.2]
    dns_servers: [192.0.2.2, 192.0.2.3]
    ipv6_routers: [00:00:5e:00:53:22]
    dhcpv6_servers: []
`
	testDHCP      = "192.0.2.2"
	testRogue     = "198.51.100.1"
	testRogueMAC  = "00:00:5e:00:53:66"
	testRefusing  = "192.0.2.60"
	testRouterMAC = "00:00:5e:00:53:22"
	testRogue6    = "fe80::66"
	rogueAuditFn  = "rogue-audit"
	dnsNameError  = 3
	sweepSettling = 200 * time.Millisecond
)

func addrList(texts ...string) []netip.Addr {
	list := make([]netip.Addr, 0, len(texts))
	for _, text := range texts {
		list = append(list, netip.MustParseAddr(text))
	}

	return list
}

// rogueLAN is a LAN with its DHCP server, a home router that also gives addresses and resolves, a printer
// that resolves and a host that refuses queries. Over IPv6 its router advertises, the home router too and
// answers DHCPv6, and another router advertises without giving hosts anything.
// rogueOffers are the offer of the DHCP server of the LAN, of the address offered, and that of a rogue one.
func rogueOffers(offered string) []dhcpprobe.Offer {
	return []dhcpprobe.Offer{
		{
			Server: netip.MustParseAddr(testDHCP), Source: netip.MustParseAddr(testDHCP), MAC: testRouterMAC,
			Offered: netip.MustParseAddr(offered), Routers: addrList("192.0.2.254"), DNS: addrList(testDHCP),
		},
		{
			Server: netip.MustParseAddr(testRogue), Source: netip.MustParseAddr(testRogue), MAC: testRogueMAC,
			Offered: netip.MustParseAddr("198.51.100.100"), Routers: nil, DNS: addrList(testRogue),
		},
	}
}

func rogueLAN(t *testing.T, configText string) *audit {
	t.Helper()

	audit := newAudit(t, configText)
	audit.table("192.0.2.50 00:00:5e:00:53:01 eth0")
	audit.offers[testInterface] = rogueOffers("192.0.2.100")
	audit.dnsAnswers = map[netip.Addr]int{
		netip.MustParseAddr(testDHCP): 0, netip.MustParseAddr("192.0.2.3"): 0,
		netip.MustParseAddr(testPrinter): dnsNameError, netip.MustParseAddr(testRefusing): dnsRefused,
	}
	audit.heard6[testInterface] = &dhcpprobe.Heard{
		Routers: []dhcpprobe.Router{
			{
				Source: netip.MustParseAddr("fe80::1"), MAC: testRouterMAC,
				Prefixes: []netip.Prefix{netip.MustParsePrefix("2001:db8:1::/64")}, DNS: nil,
				Lifetime: 30 * time.Minute, Managed: false, Other: false,
			},
			{
				Source: netip.MustParseAddr(testRogue6), MAC: testRogueMAC,
				Prefixes: []netip.Prefix{netip.MustParsePrefix("2001:db8:66::/64")}, DNS: addrList("2001:db8::66"),
				Lifetime: 30 * time.Minute, Managed: false, Other: true,
			},
			{
				Source: netip.MustParseAddr("fe80::77"), MAC: "00:00:5e:00:53:77", Prefixes: nil, DNS: nil,
				Lifetime: 0, Managed: false, Other: false,
			},
		},
		Servers: []dhcpprobe.Advertise{{
			Source: netip.MustParseAddr(testRogue6), MAC: testRogueMAC, Offered: addrList("2001:db8:66::100"),
			DNS: addrList("2001:db8::66"),
		}},
	}

	return audit
}

func (a *audit) rogue(args map[string]any) (string, error) {
	a.t.Helper()

	return a.function(rogueAuditFn, args)
}

func TestRogueAuditReportsTheServersTheConfigurationDoesNotList(t *testing.T) {
	t.Parallel()

	audit := rogueLAN(t, serversConfig)

	output, err := audit.rogue(map[string]any{paramJSON: true})
	if err != nil {
		t.Fatal(err)
	}

	var report rogueReport

	decode(t, output, &report)

	problems := problemsOf(report.Findings)

	want := []string{
		"alert rogue-dhcp|198.51.100.1|" + testRogueMAC + "|eth0|",
		"alert rogue-dhcpv6|fe80::66|" + testRogueMAC + "|eth0|",
		"alert rogue-dns|192.0.2.50",
		"alert rogue-dns|198.51.100.1",
		"alert rogue-dns|2001:db8::66",
		"alert rogue-router|fe80::66|" + testRogueMAC + "|eth0|",
		"warning rogue-dns|192.0.2.60",
		"warning rogue-router|fe80::77|00:00:5e:00:53:77|eth0|",
	}
	if !slices.Equal(problems, want) || report.Alerts != 6 || report.Warnings != 2 {
		t.Errorf("problems = %q; want %q\n%s", problems, want, output)
	}

	// Every address of the network was asked, and the ARP table gives the printer's MAC address.
	if len(audit.asked) != 254 || audit.asked[0].String() != testOwnAddress ||
		!slices.Contains(report.Servers, server{
			Service: serviceDNS, IP: testPrinter, MAC: testPrinterMAC, Interface: testInterface, Status: statusRogue,
			Detail: "answers DNS queries",
		}) || !slices.Contains(report.Servers, server{
		Service: serviceDNS, IP: testDHCP, MAC: "", Interface: "", Status: statusAllowed,
		Detail: "answers DNS queries; announced by DHCP server 192.0.2.2 on eth0",
	}) {
		t.Errorf("asked %d addresses from %v; servers %+v", len(audit.asked), audit.asked[:1], report.Servers)
	}

	output, err = audit.rogue(map[string]any{paramStrict: true})
	if !errors.Is(err, action.ErrFindings) ||
		!strings.Contains(output, "dhcp         198.51.100.1  "+testRogueMAC+"  eth0       rogue      offers "+
			"198.51.100.100; DNS 198.51.100.1") ||
		!strings.Contains(output, "not in lan.dhcp_servers: offers 198.51.100.100; DNS 198.51.100.1") ||
		!strings.Contains(output, "not in lan.dns_servers: refuses DNS queries") {
		t.Fatalf("strict = %v\n%s", err, output)
	}
}

func TestRogueAuditReportsTheIPv6RoutersAndDHCPv6ServersNotListed(t *testing.T) {
	t.Parallel()

	// The router is allowed by its MAC address; dhcpv6_servers is set but empty, so it allows none.
	output, err := rogueLAN(t, serversConfig).rogue(map[string]any{paramStrict: true})
	if !errors.Is(err, action.ErrFindings) ||
		!strings.Contains(output, "eth0: 3 IPv6 router advertisements, 1 DHCPv6 answers") ||
		!strings.Contains(output, "ipv6-router  fe80::1       "+testRouterMAC+"  eth0       allowed    default router "+
			"for 30m0s; prefix 2001:db8:1::/64") ||
		!strings.Contains(output, "not in lan.ipv6_routers: default router for 30m0s; prefix 2001:db8:66::/64; "+
			"DNS 2001:db8::66; other configuration by DHCPv6") ||
		!strings.Contains(output, "not in lan.ipv6_routers: no default route") ||
		!strings.Contains(output, "not in lan.dhcpv6_servers: offers 2001:db8:66::100; DNS 2001:db8::66") {
		t.Fatalf("strict = %v\n%s", err, output)
	}
}

func TestRogueAuditListsTheServersWithoutAList(t *testing.T) {
	t.Parallel()

	// The /16 of another interface is too large to ask every address of.
	audit := rogueLAN(t, "global:\n  user: admin\n")
	audit.extra = []ownInterface{{
		name: otherInterface, mac: "00:00:5e:00:53:fd", addrs: addrList("198.51.0.1"),
		nets: []netip.Prefix{netip.MustParsePrefix("198.51.0.0/16")},
	}}
	audit.ipv6Errs[otherInterface] = fmt.Errorf("IPv6 solicit on eth1: %w", dhcpprobe.ErrNoIPv6)

	output, err := audit.rogue(map[string]any{paramStrict: true, paramWarnings: true})
	if err != nil || strings.Contains(output, statusRogue) || len(audit.asked) != 254 ||
		!strings.Contains(output, "eth0, eth1: 2 DHCP offers, 254 addresses asked for DNS, 4 answered") ||
		!strings.Contains(output, "eth0, eth1: 3 IPv6 router advertisements, 1 DHCPv6 answers") ||
		!strings.Contains(output, "eth1: no IPv6 link-local address, so no IPv6 router or DHCPv6 server is asked") ||
		!strings.Contains(output, "198.51.0.0/16: larger than /22, its addresses are not asked for DNS") ||
		!strings.Contains(output, "global.lan.dhcp_servers is not set: those heard are listed, not checked") ||
		!strings.Contains(output, "global.lan.dns_servers is not set") ||
		!strings.Contains(output, "global.lan.ipv6_routers is not set") ||
		!strings.Contains(output, "global.lan.dhcpv6_servers is not set") ||
		!strings.Contains(output, "dns          192.0.2.60    -                  -          unchecked  refuses") {
		t.Fatalf("without lists = %v, asked %d\n%s", err, len(audit.asked), output)
	}
}

func TestRogueAuditFailsWithoutTheDiscover(t *testing.T) {
	t.Parallel()

	audit := rogueLAN(t, serversConfig)
	audit.dhcpErr = errNoCapture

	_, err := audit.rogue(nil)
	if !errors.Is(err, errNoCapture) || audit.asked != nil {
		t.Fatalf("rogue-audit = %v, asked %d", err, len(audit.asked))
	}

	// Asking the IPv6 routers fails the audit too, unless the interface has no IPv6 at all.
	audit.dhcpErr = nil
	audit.ipv6Errs[testInterface] = errNoCapture

	_, err = audit.rogue(nil)
	if !errors.Is(err, errNoCapture) || audit.asked != nil {
		t.Fatalf("rogue-audit without IPv6 = %v, asked %d", err, len(audit.asked))
	}

	_, err = audit.rogue(map[string]any{paramDuration: "31s"})
	if !errors.Is(err, action.ErrArguments) {
		t.Fatalf("duration 31s = %v", err)
	}
}

func TestDNSSweepTellsWhoAnswers(t *testing.T) {
	t.Parallel()

	endpoint, err := netip.ParseAddrPort(dnsfake.Serve(t, nil))
	if err != nil {
		t.Fatal(err)
	}

	// Nothing listens on the other loopback addresses; the twelve queries make a pause.
	targets := []netip.Addr{}
	for addr := endpoint.Addr(); len(targets) < 12; addr = addr.Next() {
		targets = append(targets, addr)
	}

	sweeper := &dnsSweeper{wait: sleep.For, settle: sweepSettling, port: endpoint.Port()}

	answers, err := sweeper.ask(t.Context(), targets)
	if err != nil || len(answers) != 1 || answers[endpoint.Addr()] != dnsNameError {
		t.Fatalf("answers = %v, %v", answers, err)
	}
}

// A home router that shares the address of the DHCP server, or a rogue server that takes its identifier,
// sends its offers from another MAC address than the ARP table of this host gives that address.
func TestRogueAuditFindsAnOfferThatTakesTheIdentifierOfAnAllowedServer(t *testing.T) {
	t.Parallel()

	impostor := dhcpprobe.Offer{
		Server: netip.MustParseAddr(testDHCP), Source: netip.MustParseAddr(testDHCP), MAC: testRogueMAC,
		Offered: netip.MustParseAddr("192.0.2.200"), Routers: nil, DNS: nil,
	}

	for configText, want := range map[string][]string{
		serversConfig: {
			"alert rogue-dhcp|" + testDHCP + "|" + testRogueMAC + "|eth0|",
			"alert rogue-dhcp|" + testRogue + "|" + testRogueMAC + "|eth0|",
		},
		strings.Replace(serversConfig, "dhcp_servers: [192.0.2.2]", "dhcp_servers: [192.0.2.2, "+testRogueMAC+"]",
			1): nil,
	} {
		audit := rogueLAN(t, configText)
		audit.table("192.0.2.50 00:00:5e:00:53:01 eth0", testDHCP+" "+testRouterMAC+" eth0")
		audit.offers[testInterface] = append(audit.offers[testInterface], impostor)

		output, err := audit.rogue(map[string]any{paramJSON: true})
		if output == "" {
			t.Fatal(err)
		}

		var report rogueReport

		decode(t, output, &report)

		var dhcp []string

		for _, problem := range problemsOf(report.Findings) {
			if strings.Contains(problem, kindRogueDHCP+"|") {
				dhcp = append(dhcp, problem)
			}
		}

		if !slices.Equal(dhcp, want) {
			t.Errorf("rogue DHCP = %q; want %q\n%s", dhcp, want, output)
		}

		if want != nil && !strings.Contains(output, "the ARP table of this host gives "+testDHCP+" to "+testRouterMAC) {
			t.Errorf("no reason given:\n%s", output)
		}
	}
}

// A LAN where nobody answers lists no server, as an empty list rather than null, for clients that iterate it.
func TestRogueAuditListsNoServerAsAnEmptyList(t *testing.T) {
	t.Parallel()

	audit := newAudit(t, serversConfig)
	audit.table("192.0.2.50 00:00:5e:00:53:01 eth0")

	output, err := audit.rogue(map[string]any{paramJSON: true})
	if err != nil || !strings.Contains(output, `"servers": []`) {
		t.Fatalf("nobody answering = %v\n%s", err, output)
	}
}

// A server the lists allow can still hand hosts another gateway, another resolver or addresses of another
// network: what it announces is checked against gateways, dns_servers and prefixes.
func TestRogueAuditChecksWhatTheAllowedServersAnnounce(t *testing.T) {
	t.Parallel()

	output, err := announcingLAN(t).rogue(map[string]any{paramJSON: true})
	if output == "" {
		t.Fatal(err)
	}

	var report rogueReport

	decode(t, output, &report)

	problems := problemsOf(report.Findings)

	// The rogue servers' own alerts already tell what they give: they get no prefix alert of their own.
	for _, want := range []string{
		"alert rogue-dns|2001:db8::bad",
		"alert rogue-gateway|192.0.2.254",
		"alert rogue-prefix|192.0.2.2|" + testRouterMAC + "|eth0|",
		"alert rogue-prefix|fe80::1|" + testRouterMAC + "|eth0|",
		"alert rogue-prefix|fe80::5|00:00:5e:00:53:05|eth0|",
	} {
		if !slices.Contains(problems, want) {
			t.Errorf("no %q in %q", want, problems)
		}
	}

	if slices.Contains(problems, "alert rogue-dns|2001:db8:1::53") ||
		slices.ContainsFunc(problems, func(problem string) bool {
			return strings.HasPrefix(problem, "alert rogue-prefix|"+testRogue)
		}) {
		t.Errorf("problems = %q", problems)
	}

	for _, detail := range []string{
		"offers 192.0.3.100, outside lan.prefixes: offers 192.0.3.100; router 192.0.2.254; DNS 192.0.2.2",
		"advertises 2001:db8:9::/64, outside lan.prefixes",
		"offers 2001:db8:7::100, outside lan.prefixes",
		"not in lan.gateways: announced by DHCP server 192.0.2.2 on eth0",
		"not in lan.dns_servers: announced by IPv6 router fe80::1 on eth0",
	} {
		if !strings.Contains(output, detail) {
			t.Errorf("no %q in\n%s", detail, output)
		}
	}
}

// announcingLAN is the LAN of rogueLAN where the servers allowed give hosts what the lists do not allow: the
// DHCP server another network and gateway, the router another prefix and resolver, and a DHCPv6 server another
// prefix besides one allowed.
func announcingLAN(t *testing.T) *audit {
	t.Helper()

	audit := rogueLAN(t, strings.NewReplacer(
		"dhcpv6_servers: []", "dhcpv6_servers: ['fe80::5']\n    gateways: [192.0.2.1]\n"+
			"    prefixes: [192.0.2.0/24, '2001:db8:1::/48']",
		"dns_servers: [192.0.2.2, 192.0.2.3]", "dns_servers: [192.0.2.2, 192.0.2.3, '2001:db8:1::53']",
	).Replace(serversConfig))
	audit.heard6[testInterface] = &dhcpprobe.Heard{
		Routers: []dhcpprobe.Router{
			{
				Source: netip.MustParseAddr(
					"fe80::1",
				),
				MAC: testRouterMAC,
				DNS: addrList("2001:db8:1::53", "2001:db8::bad"),
				Prefixes: []netip.Prefix{
					netip.MustParsePrefix("2001:db8:1::/64"), netip.MustParsePrefix("2001:db8:9::/64"),
				},
				Lifetime: 30 * time.Minute,
				Managed:  false,
				Other:    false,
			},
		},
		Servers: []dhcpprobe.Advertise{{
			Source: netip.MustParseAddr("fe80::5"), MAC: "00:00:5e:00:53:05",
			Offered: addrList("2001:db8:1::100", "2001:db8:7::100"), DNS: nil,
		}},
	}
	audit.offers[testInterface] = rogueOffers("192.0.3.100")

	return audit
}

// A home router that shares its address with this host, the DHCP server of the LAN: /proc/net/arp never holds the
// addresses of the host itself.
func TestRogueAuditTellsAServerThatTakesTheAddressOfThisHost(t *testing.T) {
	t.Parallel()

	audit := rogueLAN(t, strings.Replace(serversConfig, "dhcp_servers: [192.0.2.2]",
		"dhcp_servers: ["+testOwnAddress+"]", 1))
	own := netip.MustParseAddr(testOwnAddress)
	offer := func(mac string) dhcpprobe.Offer {
		return dhcpprobe.Offer{
			Server: own, Source: own, MAC: mac, Offered: netip.MustParseAddr("192.0.2.200"), Routers: nil, DNS: nil,
		}
	}
	audit.offers[testInterface] = []dhcpprobe.Offer{offer(testOwnMAC), offer(testRogueMAC)}

	output, err := audit.rogue(map[string]any{paramJSON: true})
	if err != nil {
		t.Fatal(err)
	}

	var report rogueReport

	decode(t, output, &report)

	var status []string

	for _, item := range report.Servers {
		if item.Service == serviceDHCP {
			status = append(status, item.MAC+" "+item.Status)
		}
	}

	slices.Sort(status)

	want := []string{testOwnMAC + " " + statusAllowed, testRogueMAC + " " + statusRogue}
	slices.Sort(want)

	if !slices.Equal(status, want) ||
		!slices.Contains(problemsOf(report.Findings), "alert rogue-dhcp|"+testOwnAddress+"|"+testRogueMAC+"|eth0|") {
		t.Errorf("DHCP servers = %q, want %q; findings %q", status, want, problemsOf(report.Findings))
	}
}

// arp-watch heard a router giving a route; now it advertises without one, which is a warning of the same problem.
func TestRogueAuditKeepsTheAlertArpWatchMade(t *testing.T) {
	t.Parallel()

	audit := rogueLAN(t, serversConfig)

	advertised, known := audit.heard6[testInterface]
	if !known || len(advertised.Routers) < 2 {
		t.Fatal("the LAN has no second router")
	}

	router := advertised.Routers[1]

	lists, err := audit.cfg.Global.LAN.Servers()
	if err != nil {
		t.Fatal(err)
	}

	found := func(router dhcpprobe.Router, at time.Time) []finding {
		_, routers := routerFindings(lists, []heardIPv6{{
			iface: testInterface, heard: &dhcpprobe.Heard{Routers: []dhcpprobe.Router{router}, Servers: nil},
		}}, at)

		return routers
	}
	heard := found(router, audit.clock.Add(-time.Minute))

	router.Lifetime, router.Prefixes, router.DNS, router.Managed, router.Other = 0, nil, nil, false, false

	report := &rogueReport{lanReport: settled(found(router, audit.clock), nil), Servers: nil}
	report.withHeard(heard)

	want := []string{"alert rogue-router|" + testRogue6 + "|" + testRogueMAC + "|eth0|"}
	if got := problemsOf(report.Findings); !slices.Equal(got, want) || report.Alerts != 1 {
		t.Errorf("findings = %q, %d alerts; want %q", got, report.Alerts, want)
	}
}
