package network

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/transport/ipcap/ipcaptest"
)

const heardConfig = `global:
  user: admin
  lan:
    dhcp_servers: [192.0.2.3]
    ipv6_routers: ['fe80::1']
`

// arp-watch hears a router and a DHCP server the lists do not allow between two runs of rogue-audit, which
// then reports them, and a flood of DHCP clients, which arp-audit reports.
func TestArpWatchHearsRogueServersAndDHCPStarvation(t *testing.T) {
	t.Parallel()

	audit := newAudit(t, heardConfig)
	frames := make([]played, 0, 9)
	frames = append(frames,
		audit.at(0, ipcaptest.RouterAdvertisement(testIntruderMAC, "fe80::66")),
		audit.at(1, ipcaptest.RouterAdvertisement("00:00:5e:00:53:03", "fe80::1")),
		audit.at(2, ipcaptest.DHCPOffer(testIntruderMAC, "192.0.2.66", testPrinterMAC, "192.0.2.150", "192.0.2.66",
			"192.0.2.66")),
	)

	for index := range 6 {
		frames = append(frames, audit.at(3, ipcaptest.DHCPDiscover(fmt.Sprintf("02:00:00:00:00:%02x", index))))
	}

	audit.played[testInterface] = frames

	output, err := audit.watch(map[string]any{paramStrict: true, paramStarvation: 5, paramJSON: true})
	if !errors.Is(err, action.ErrFindings) {
		t.Fatalf("strict error = %v\n%s", err, output)
	}

	if got := kinds(t, output); !slices.Equal(got, []string{kindStarvation, kindRogueDHCP, kindRogueRouter}) ||
		!strings.Contains(output, "6 DHCP clients asked for an address within a minute") ||
		!strings.Contains(output, "7 DHCP messages") {
		t.Fatalf("arp-watch kinds = %q\n%s", got, output)
	}

	// rogue-audit, which hears nobody now, reports what arp-watch heard; arp-audit only the starvation.
	audit.clock = audit.clock.Add(10 * time.Minute)
	audit.table()

	output, err = audit.rogue(map[string]any{paramJSON: true})
	if got := kinds(t, output); err != nil || !slices.Equal(got, []string{kindRogueDHCP, kindRogueRouter}) ||
		!strings.Contains(output, "heard by arp-watch") {
		t.Fatalf("rogue-audit = %v, kinds %q\n%s", err, got, output)
	}

	output, err = audit.run(map[string]any{paramJSON: true})
	if got := kinds(t, output); err != nil || !slices.Equal(got, []string{kindStarvation}) {
		t.Fatalf("arp-audit = %v, kinds %q\n%s", err, got, output)
	}

	// After recent neither reports them.
	audit.clock = audit.clock.Add(time.Hour)

	output, err = audit.rogue(map[string]any{paramJSON: true})
	if got := kinds(t, output); err != nil || len(got) != 0 {
		t.Fatalf("rogue-audit later = %v, kinds %q\n%s", err, got, output)
	}
}

// kinds are the kinds of the findings of the JSON of a LAN audit, sorted.
func kinds(t *testing.T, output string) []string {
	t.Helper()

	report := decodeReport(t, output)
	names := make([]string, 0, len(report.Findings))

	for _, item := range report.Findings {
		names = append(names, item.Kind)
	}

	slices.Sort(names)

	return names
}
