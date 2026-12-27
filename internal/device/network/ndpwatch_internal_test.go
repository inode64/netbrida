package network

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/transport/ipcap/ipcaptest"
)

// The routers of the LAN of ndpConfig: two share 2001:db8::1 by VRRP, and the IPv4 gateway sends redirects.
const (
	ndpConfig = `global:
  user: admin
  lan:
    expected:
      - description: VRRP routers
        macs: ['00:00:5e:00:02:01', '00:00:5e:00:53:21']
        ips: ['2001:db8::1']
    gateways: [192.0.2.254]
    ipv6_routers: ['fe80::1']
`
	testHost6    = "2001:db8::50"
	testVRRP6    = "2001:db8::1"
	testVRRPMAC  = "00:00:5e:00:02:01"
	testGateway4 = "192.0.2.254"
)

// arp-watch reads neighbor discovery as it reads ARP: claims of this host's IPv6 addresses, probes for them,
// conflicts and flip-flops, but not between the routers lan.expected lists; and redirects toward a router
// global.lan does not list.
func TestArpWatchListensToNeighborDiscoveryAndRedirects(t *testing.T) {
	t.Parallel()

	audit := newAudit(t, ndpConfig)
	audit.played[testInterface] = ndpFrames(audit)

	output, err := audit.watch(map[string]any{paramStrict: true, paramWarnings: true, paramJSON: true})
	if !errors.Is(err, action.ErrFindings) {
		t.Errorf("strict error = %v; want ErrFindings", err)
	}

	var report struct {
		Notes    []string          `json:"notes"`
		Findings []reportedFinding `json:"findings"`
	}

	err = json.Unmarshal([]byte(output), &report)
	if err != nil {
		t.Fatalf("JSON = %v\n%s", err, output)
	}

	got := make([]string, 0, len(report.Findings))
	for _, item := range report.Findings {
		got = append(got, strings.Join([]string{item.Severity, item.Kind, item.IP, item.MAC}, " "))
	}

	want := []string{
		"alert conflict 2001:db8::50 00:00:5e:00:53:66",
		"alert flip-flop 2001:db8::50 00:00:5e:00:53:01",
		"alert gateway-claimed 2001:db8::fe 00:00:5e:00:53:66",
		"alert redirect 192.0.2.66 ",
		"alert redirect fe80::66 00:00:5e:00:53:66",
		"info mismatch 2001:db8::1 00:00:5e:00:02:01",
		"info redirect 192.0.2.254 ",
		"warning probe fe80::fe 00:00:5e:00:53:30",
	}

	slices.Sort(got)

	if !slices.Equal(got, want) {
		t.Errorf("findings = %q; want %q\n%s", got, want, output)
	}

	for _, text := range []string{
		"0 ARP frames in 1m0s and 0 dropped by the kernel, 3 stations; 1 probes, 0 gratuitous, 1 malformed; " +
			"8 neighbor discovery messages, 3 redirects",
		"claims an address of this host by a neighbor advertisement",
		"192.0.2.254 (00:00:5e:00:53:66) sends the traffic for 198.51.100.7 through it, not in lan.gateways",
		"fe80::1 (00:00:5e:00:53:03) sends the traffic for 2001:db8:5::1 through it, not in lan.ipv6_routers",
	} {
		if !strings.Contains(output, text) {
			t.Errorf("missing %q in\n%s", text, output)
		}
	}
}

// ndpFrames are an intruder claiming an address of this host and that of the printer, a probe for another,
// the two VRRP routers taking their shared address in turn, and redirects; the last frame went through a
// router, which no host takes.
func ndpFrames(audit *audit) []played {
	return []played{
		audit.at(0, ipcaptest.NeighborAdvertisement(testIntruderMAC, "fe80::66", testOwnAddress6, testIntruderMAC)),
		audit.at(1, ipcaptest.NeighborSolicitation(testProberMAC, "::", testOwnLink)),
		audit.at(2, ipcaptest.NeighborAdvertisement(testPrinterMAC, "fe80::50", testHost6, testPrinterMAC)),
		audit.at(3, ipcaptest.NeighborAdvertisement(testIntruderMAC, "fe80::66", testHost6, testIntruderMAC)),
		audit.at(4, ipcaptest.NeighborAdvertisement(testPrinterMAC, "fe80::50", testHost6, testPrinterMAC)),
		audit.at(5, ipcaptest.NeighborAdvertisement(testRadioMAC, "fe80::21", testVRRP6, testVRRPMAC)),
		audit.at(6, ipcaptest.NeighborAdvertisement("00:00:5e:00:53:21", "fe80::21", testVRRP6, "00:00:5e:00:53:21")),
		audit.at(7, ipcaptest.RouterAdvertisement("00:00:5e:00:53:03", "fe80::1")),
		audit.at(8, ipcaptest.Redirect6("00:00:5e:00:53:03", "fe80::1", "fe80::66", "2001:db8:5::1", testIntruderMAC)),
		audit.at(9, ipcaptest.Redirect4(testIntruderMAC, testGateway4, "192.0.2.66", "198.51.100.7")),
		audit.at(10, ipcaptest.Redirect4(testIntruderMAC, testGateway4, testGateway4, "198.51.100.8")),
		audit.at(11, ipcaptest.WithHops(ipcaptest.RouterAdvertisement(testIntruderMAC, "fe80::66"), 64)),
	}
}

// Without lan.gateways a redirect is a warning, and one that tells a destination is on the link is info.
func TestArpWatchWarnsOfRedirectsWithoutAList(t *testing.T) {
	t.Parallel()

	audit := newAudit(t, "global:\n  user: admin\n")
	audit.played[testInterface] = []played{
		audit.at(0, ipcaptest.Redirect4(testIntruderMAC, testGateway4, "192.0.2.66", "198.51.100.7")),
		audit.at(1, ipcaptest.Redirect6("00:00:5e:00:53:03", "fe80::1", testHost6, testHost6, testPrinterMAC)),
	}

	output, err := audit.watch(map[string]any{paramStrict: true, paramWarnings: true})
	if !errors.Is(err, action.ErrFindings) || !strings.Contains(output, "lan.gateways is not set") ||
		!strings.Contains(output, "tells that 2001:db8::50 is on the link") ||
		!strings.Contains(output, "0 alerts, 1 warnings") {
		t.Errorf("redirects without a list = %v\n%s", err, output)
	}
}

// A link-local address is one of its link: the routers of two LANs may both be fe80::1, and one of them may have
// the address this host has on the other LAN.
func TestArpWatchKeepsLinkLocalAddressesOfEachInterfaceApart(t *testing.T) {
	t.Parallel()

	const (
		router = "fe80::1"
		other  = "eth1"
	)

	audit := newAudit(t, "global:\n  user: admin\n")
	audit.extra = []ownInterface{{name: other, mac: testOtherMAC, addrs: nil, nets: nil}}

	// The first run records the baseline, and the second compares with it.
	for range 2 {
		audit.played = map[string][]played{
			testInterface: {audit.at(0, ipcaptest.RouterAdvertisement(testPrinterMAC, router))},
			other: {
				audit.at(1, ipcaptest.RouterAdvertisement(testIntruderMAC, router)),
				audit.at(2, ipcaptest.RouterAdvertisement(testRadioMAC, testOwnLink)),
			},
		}

		output, err := audit.watch(nil)
		if err != nil || !strings.Contains(output, "3 stations") || !strings.Contains(output, "0 alerts, 0 warnings") {
			t.Fatalf("routers of two LANs = %v\n%s", err, output)
		}

		audit.clock = audit.clock.Add(10 * time.Minute)
	}
}
