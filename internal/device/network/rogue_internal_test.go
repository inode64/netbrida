package network

import (
	"encoding/json"
	"errors"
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

// The DHCP server and the two resolvers of the LAN.
const (
	serversConfig = `global:
  user: admin
  lan:
    dhcp_servers: [192.0.2.2]
    dns_servers: [192.0.2.2, 192.0.2.3]
`
	testDHCP      = "192.0.2.2"
	testRogue     = "198.51.100.1"
	testRogueMAC  = "00:00:5e:00:53:66"
	testRefusing  = "192.0.2.60"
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
// that resolves and a host that refuses queries.
func rogueLAN(t *testing.T, configText string) *audit {
	t.Helper()

	audit := newAudit(t, configText)
	audit.table("192.0.2.50 00:00:5e:00:53:01 eth0")
	audit.offers[testInterface] = []dhcpprobe.Offer{
		{
			Server: netip.MustParseAddr(testDHCP), Source: netip.MustParseAddr(testDHCP), MAC: "00:00:5e:00:53:22",
			Offered: netip.MustParseAddr("192.0.2.100"), Routers: addrList("192.0.2.254"), DNS: addrList(testDHCP),
		},
		{
			Server: netip.MustParseAddr(testRogue), Source: netip.MustParseAddr(testRogue), MAC: testRogueMAC,
			Offered: netip.MustParseAddr("198.51.100.100"), Routers: nil, DNS: addrList(testRogue),
		},
	}
	audit.dnsAnswers = map[netip.Addr]int{
		netip.MustParseAddr(testDHCP): 0, netip.MustParseAddr("192.0.2.3"): 0,
		netip.MustParseAddr(testPrinter): dnsNameError, netip.MustParseAddr(testRefusing): dnsRefused,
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

	err = json.Unmarshal([]byte(output), &report)
	if err != nil {
		t.Fatalf("%v\n%s", err, output)
	}

	problems := make([]string, 0, len(report.Findings))
	for _, item := range report.Findings {
		problems = append(problems, item.Severity+" "+item.Problem)
	}

	want := []string{
		"alert rogue-dhcp|198.51.100.1|" + testRogueMAC + "|eth0|", "alert rogue-dns|192.0.2.50",
		"alert rogue-dns|198.51.100.1", "warning rogue-dns|192.0.2.60",
	}
	if !slices.Equal(problems, want) || report.Alerts != 3 || report.Warnings != 1 {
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
		!strings.Contains(output, "dhcp     198.51.100.1  "+testRogueMAC+"  eth0       rogue    offers "+
			"198.51.100.100; DNS 198.51.100.1") ||
		!strings.Contains(output, "not in lan.dhcp_servers: offers 198.51.100.100; DNS 198.51.100.1") ||
		!strings.Contains(output, "not in lan.dns_servers: refuses DNS queries") {
		t.Fatalf("strict = %v\n%s", err, output)
	}
}

func TestRogueAuditListsTheServersWithoutAList(t *testing.T) {
	t.Parallel()

	// The /16 of another interface is too large to ask every address of.
	audit := rogueLAN(t, "global:\n  user: admin\n")
	audit.extra = []ownInterface{{
		name: "eth1", mac: "00:00:5e:00:53:fd", addrs: addrList("198.51.0.1"),
		nets: []netip.Prefix{netip.MustParsePrefix("198.51.0.0/16")},
	}}

	output, err := audit.rogue(map[string]any{paramStrict: true, paramWarnings: true})
	if err != nil || strings.Contains(output, statusRogue) || len(audit.asked) != 254 ||
		!strings.Contains(output, "eth0, eth1: 2 DHCP offers, 254 addresses asked for DNS, 4 answered") ||
		!strings.Contains(output, "198.51.0.0/16: larger than /22, its addresses are not asked for DNS") ||
		!strings.Contains(output, "global.lan.dhcp_servers is not set: those servers are listed, not checked") ||
		!strings.Contains(output, "global.lan.dns_servers is not set") ||
		!strings.Contains(output, "dns      192.0.2.60    -                  -          unchecked  refuses") {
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
