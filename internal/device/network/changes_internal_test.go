package network

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/transport/arpcap/arpcaptest"
	"github.com/inode64/netbrida/internal/transport/snmpclient"
)

// MAC addresses of locateAgents: the printer hangs from sw-a gi1, and two devices from sw-b gi2.
const (
	testDeviceMAC = "00:00:5e:00:53:03"
	testPeerMAC   = "00:00:5e:00:53:02"
	testPrinterAt = "sw-a gi1"
	testDeviceAt  = "sw-b gi2"
	// testDeviceIP is the address of the device of testDeviceMAC.
	testDeviceIP = "192.0.2.52"
)

// auditFindings runs an audit for its JSON object and returns its findings.
func (a *audit) auditFindings(function string) []reportedFinding {
	a.t.Helper()

	var report arpReport

	a.read(function, map[string]any{}, &report)

	return report.Findings
}

// findingOf is the finding of kind about addr, or nil.
func findingOf(found []reportedFinding, kind, addr string) *reportedFinding {
	index := slices.IndexFunc(found, func(item reportedFinding) bool { return item.Kind == kind && item.IP == addr })
	if index < 0 {
		return nil
	}

	return &found[index]
}

func kindsOf(found []reportedFinding) string {
	kinds := make([]string, 0, len(found))
	for _, item := range found {
		kinds = append(kinds, item.Kind+" "+item.IP)
	}

	return strings.Join(kinds, ", ")
}

func TestArpAuditTellsTheSwitchPortsOfAChangeAndAMACAddressThatMoved(t *testing.T) {
	t.Parallel()

	audit := newAudit(t, locateConfig)
	audit.table("192.0.2.50 00:00:5e:00:53:01 eth0", "192.0.2.52 00:00:5e:00:53:03 eth0")
	audit.auditFindings("arp-audit")

	// The device of 192.0.2.52 takes the address of the printer five minutes later.
	audit.clock = audit.clock.Add(5 * time.Minute)
	audit.table("192.0.2.50 00:00:5e:00:53:03 eth0")

	found := audit.auditFindings("arp-audit")
	checkTakenAddress(t, found)

	// The next run reports both from the events, and reports no other change.
	audit.clock = audit.clock.Add(5 * time.Minute)

	found = audit.auditFindings("arp-audit")
	if len(found) != 2 || findingOf(found, kindChanged, testPrinter) == nil ||
		findingOf(found, kindReaddressed, testPrinter) == nil {
		t.Fatalf("second run = %s", kindsOf(found))
	}
}

// checkTakenAddress checks the findings of the device of testDeviceMAC taking the address of the printer.
func checkTakenAddress(t *testing.T, found []reportedFinding) {
	t.Helper()

	changed := findingOf(found, kindChanged, testPrinter)
	if changed == nil || changed.Severity != severityAlert || changed.MAC != testDeviceMAC ||
		changed.Previous != testPrinterMAC || changed.Where != testDeviceAt ||
		changed.Detail != testPrinterMAC+" was on "+testPrinterAt {
		t.Fatalf("changed = %+v in %s", changed, kindsOf(found))
	}

	moved := findingOf(found, kindReaddressed, testPrinter)
	if moved == nil || moved.Severity != severityWarning || moved.MAC != testDeviceMAC ||
		moved.Previous != testDeviceIP || moved.Where != testDeviceAt || moved.Problem != "readdressed|"+testDeviceMAC ||
		!strings.HasPrefix(moved.Detail, "had "+testDeviceIP+" until ") {
		t.Fatalf("readdressed = %+v in %s", moved, kindsOf(found))
	}
}

func TestArpAuditLeavesAMACAddressThatHoldsBothAddressesToMultiIP(t *testing.T) {
	t.Parallel()

	audit := newAudit(t, locateConfig)
	audit.table("192.0.2.50 00:00:5e:00:53:01 eth0")
	audit.auditFindings("arp-audit")

	audit.clock = audit.clock.Add(5 * time.Minute)
	audit.table("192.0.2.50 00:00:5e:00:53:01 eth0", "192.0.2.57 00:00:5e:00:53:01 eth0",
		"169.254.7.7 00:00:5e:00:53:03 eth0")

	found := audit.auditFindings("arp-audit")
	if findingOf(found, kindReaddressed, "192.0.2.57") != nil || findingOf(found, kindMultiIP, testPrinter) == nil {
		t.Fatalf("both addresses = %s", kindsOf(found))
	}

	// A link-local address, which a host takes while DHCP does not answer, is no address it had.
	audit.clock = audit.clock.Add(5 * time.Minute)
	audit.table("192.0.2.52 00:00:5e:00:53:03 eth0")

	found = audit.auditFindings("arp-audit")
	if findingOf(found, kindReaddressed, testDeviceIP) != nil {
		t.Fatalf("readdressed from a link-local address: %s", kindsOf(found))
	}

	// Long after the printer last held its first address, a new one is no change.
	audit.clock = audit.clock.Add(3 * time.Hour)
	audit.table("192.0.2.58 00:00:5e:00:53:01 eth0")

	found = audit.auditFindings("arp-audit")
	if findingOf(found, kindReaddressed, "192.0.2.58") != nil {
		t.Fatalf("readdressed past recent: %s", kindsOf(found))
	}
}

func TestChangeExemptLeavesOutTheChangesOfItsHosts(t *testing.T) {
	t.Parallel()

	for _, exempt := range []string{testPrinter, testDeviceMAC, "00-00-5e-00-53-01"} {
		audit := newAudit(t, locateConfig)
		audit.cfg.Global.LAN.ChangeExempt = []string{exempt}
		audit.table("192.0.2.50 00:00:5e:00:53:01 eth0", "192.0.2.52 00:00:5e:00:53:03 eth0")
		audit.auditFindings("arp-audit")

		audit.clock = audit.clock.Add(5 * time.Minute)
		audit.table("192.0.2.50 00:00:5e:00:53:03 eth0")

		found := audit.auditFindings("arp-audit")
		changed := findingOf(found, kindChanged, testPrinter)
		moved := findingOf(found, kindReaddressed, testPrinter)

		// The printer's MAC address only exempts the change of its address, not the device that moved.
		if changed != nil || (moved != nil) != (exempt == "00-00-5e-00-53-01") {
			t.Errorf("exempt %s: %s", exempt, kindsOf(found))
		}
	}

	// A capture leaves out the conflicts and the MAC addresses holding several addresses of those hosts.
	audit := newAudit(t, locateConfig)
	audit.cfg.Global.LAN.ChangeExempt = []string{testIntruderMAC}
	audit.played[testInterface] = []played{
		audit.at(0, arpcaptest.Request(testPrinterMAC, testPrinter, testOwnAddress)),
		audit.at(1, arpcaptest.Request(testIntruderMAC, testPrinter, testOwnAddress)),
		audit.at(2, arpcaptest.Request(testIntruderMAC, "192.0.2.57", testOwnAddress)),
	}

	found := audit.auditFindings("arp-watch")
	if findingOf(found, kindConflict, testPrinter) != nil || len(found) != 0 {
		t.Fatalf("exempt capture = %s", kindsOf(found))
	}
}

func TestArpWatchTellsTheSwitchPortArpAuditSaw(t *testing.T) {
	t.Parallel()

	audit := newAudit(t, locateConfig)
	audit.table("192.0.2.50 00:00:5e:00:53:01 eth0")
	audit.auditFindings("arp-audit")

	// The printer takes another address, and an intruder that no run saw claims the address of a device
	// within the minute.
	audit.clock = audit.clock.Add(5 * time.Minute)
	audit.played[testInterface] = []played{
		audit.at(0, arpcaptest.Request(testPrinterMAC, "192.0.2.57", testOwnAddress)),
		audit.at(1, arpcaptest.Request(testDeviceMAC, testWatched, testOwnAddress)),
		audit.at(2, arpcaptest.Request(testIntruderMAC, testWatched, testOwnAddress)),
	}

	found := audit.auditFindings("arp-watch")

	moved := findingOf(found, kindReaddressed, "192.0.2.57")
	if moved == nil || moved.Where != testPrinterAt || moved.Previous != testPrinter {
		t.Fatalf("readdressed = %+v in %s", moved, kindsOf(found))
	}

	conflict := findingOf(found, kindConflict, testWatched)
	if conflict == nil || conflict.Where != "" || conflict.MAC != testIntruderMAC {
		t.Fatalf("conflict = %+v in %s", conflict, kindsOf(found))
	}

	// arp-audit reports what the capture kept with the port the switches tell now.
	audit.clock = audit.clock.Add(time.Minute)
	audit.table("192.0.2.57 00:00:5e:00:53:01 eth0")

	switchB, known := audit.agents[testSwitchBAddress]
	if !known || switchB == nil {
		t.Fatal("locateAgents lost sw-b")
	}

	switchB.Variables = append(switchB.Variables,
		variable(dot1dTpFdbPort+".0.0.94.0.83.102", snmpclient.TagInteger, "2"))

	found = audit.auditFindings("arp-audit")

	conflict = findingOf(found, kindConflict, testWatched)
	if conflict == nil || conflict.Where != testDeviceAt {
		t.Fatalf("conflict from the capture = %+v in %s", conflict, kindsOf(found))
	}
}

func TestArpAuditTellsTheSwitchPortsOfAChangeInTheARPTableOfASwitch(t *testing.T) {
	t.Parallel()

	audit := newAudit(t, locateConfig)
	audit.table()
	audit.auditFindings("arp-audit")

	switchB, known := audit.agents[testSwitchBAddress]
	if !known || switchB == nil {
		t.Fatal("locateAgents lost sw-b")
	}

	entry := slices.IndexFunc(switchB.Variables, func(item snmpclient.Variable) bool {
		return strings.HasSuffix(item.OID, ".192.0.2.51")
	})

	if entry < 0 {
		t.Fatal("locateAgents lost the ARP entry of sw-b")
	}

	switchB.Variables[entry] = variable(ipNetToPhysicalPhysAddress+".2.1.4.192.0.2.51", snmpclient.TagHexString,
		"00005e005303")
	audit.clock = audit.clock.Add(5 * time.Minute)

	found := audit.auditFindings("arp-audit")

	changed := findingOf(found, kindChanged, "192.0.2.51")
	if changed == nil || changed.Where != "ARP table of sw-b" ||
		changed.Detail != testDeviceMAC+" is on "+testDeviceAt+", "+testPeerMAC+" was on "+testDeviceAt {
		t.Fatalf("changed in the switch = %+v in %s", changed, kindsOf(found))
	}
}

const testDHCPRange = "192.0.2.100-192.0.2.199"

// testLeases is an ISC lease database at the clock of newAudit: 192.0.2.100 leased to the printer,
// 192.0.2.101 leased to a device until the day before, and 192.0.2.103 leased to another MAC address than the
// one that uses it.
const testLeases = `lease 192.0.2.100 {
  starts 1 2026/01/05 09:00:00;
  ends 2 2026/01/06 09:00:00;
  binding state active;
  hardware ethernet 00:00:5e:00:53:01;
}
lease 192.0.2.101 {
  starts 0 2026/01/04 09:00:00;
  ends 0 2026/01/04 10:00:00;
  binding state active;
  hardware ethernet 00:00:5e:00:53:02;
}
lease 192.0.2.103 {
  starts 1 2026/01/05 09:00:00;
  ends 2 2026/01/06 09:00:00;
  binding state active;
  hardware ethernet 00:00:5e:00:53:08;
}
`

func TestTheARPAuditsTellAnAddressOfTheDHCPRangesUsedWithoutALease(t *testing.T) {
	t.Parallel()

	audit := newAudit(t, locateConfig)
	database := filepath.Join(t.TempDir(), "dhcpd.leases")

	err := os.WriteFile(database, []byte(testLeases), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	lan := &audit.cfg.Global.LAN
	lan.DHCPRanges, lan.DHCPExempt = []string{testDHCPRange}, []string{"00:00:5e:00:53:09"}
	audit.cfg.Global.DHCP = config.DHCP{Type: config.DHCPISC, DB: database}
	audit.table("192.0.2.50 00:00:5e:00:53:07 eth0", "192.0.2.100 00:00:5e:00:53:01 eth0",
		"192.0.2.101 00:00:5e:00:53:02 eth0", "192.0.2.102 00:00:5e:00:53:03 eth0",
		"192.0.2.103 00:00:5e:00:53:04 eth0", "192.0.2.104 00:00:5e:00:53:09 eth0")

	found := audit.auditFindings("arp-audit")

	fixed := findingOf(found, kindNoLease, "192.0.2.102")
	if fixed == nil || fixed.Severity != severityWarning || fixed.Where != testDeviceAt ||
		fixed.Detail != "in the DHCP range 192.0.2.100-192.0.2.199 without a lease: a fixed address" {
		t.Fatalf("fixed address = %+v in %s", fixed, kindsOf(found))
	}

	const leasedTo = "in the DHCP range 192.0.2.100-192.0.2.199, leased to 00:00:5e:00:53:08 until "

	taken := findingOf(found, kindNoLease, "192.0.2.103")
	if taken == nil || taken.Previous != "00:00:5e:00:53:08" || !strings.HasPrefix(taken.Detail, leasedTo) {
		t.Fatalf("address leased to another = %+v in %s", taken, kindsOf(found))
	}

	if countNoLease(found) != 2 {
		t.Fatalf("no-lease beyond the fixed and the taken address: %s", kindsOf(found))
	}

	// A capture tells it too, and keeps it for arp-audit.
	audit.clock = audit.clock.Add(time.Minute)
	audit.played[testInterface] = []played{audit.at(0, arpcaptest.Request(testDeviceMAC, "192.0.2.105",
		testOwnAddress))}

	found = audit.auditFindings("arp-watch")
	if item := findingOf(found, kindNoLease, "192.0.2.105"); item == nil || item.Where != testDeviceAt {
		t.Fatalf("capture = %+v in %s", item, kindsOf(found))
	}
}

// Each capture keeps what lasts again, and arp-audit finds one of the two by itself: each is one warning.
func TestAProblemThatLastsIsToldOnce(t *testing.T) {
	t.Parallel()

	audit := newAudit(t, locateConfig)
	database := filepath.Join(t.TempDir(), "dhcpd.leases")

	err := os.WriteFile(database, []byte(testLeases), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	audit.cfg.Global.LAN.DHCPRanges = []string{testDHCPRange}
	audit.cfg.Global.DHCP = config.DHCP{Type: config.DHCPISC, DB: database}
	audit.table("192.0.2.102 00:00:5e:00:53:03 eth0")

	for range 3 {
		audit.clock = audit.clock.Add(9 * time.Minute)
		audit.played[testInterface] = []played{
			audit.at(0, arpcaptest.Request(testDeviceMAC, "192.0.2.105", testOwnAddress)),
			audit.at(0, arpcaptest.Request("00:00:5e:00:53:03", "192.0.2.102", testOwnAddress)),
		}
		audit.auditFindings("arp-watch")
	}

	audit.clock = audit.clock.Add(time.Minute)

	found := audit.auditFindings("arp-audit")
	if countNoLease(found) != 2 {
		t.Fatalf("two lasting problems = %s", kindsOf(found))
	}

	if item := findingOf(found, kindNoLease, "192.0.2.105"); item == nil ||
		!item.At.Equal(audit.clock.Add(-time.Minute)) {
		t.Fatalf("address of the last capture = %+v at %s", item, audit.clock)
	}
}

func TestTheDHCPRangesNeedALeaseDatabase(t *testing.T) {
	t.Parallel()

	// What the configuration turns off is not checked on purpose; a database that is not there may come back.
	for kind, want := range map[string]string{
		"":              "no DHCP lease database on this host: the addresses of global.lan.dhcp_ranges are not checked",
		config.DHCPNone: "global.dhcp.type is none: the addresses of global.lan.dhcp_ranges are not checked",
	} {
		audit := newAudit(t, locateConfig)
		audit.cfg.Global.LAN.DHCPRanges = []string{"192.0.2.0/24"}
		audit.cfg.Global.DHCP.Type = kind
		audit.table("192.0.2.102 00:00:5e:00:53:03 eth0")

		var report arpReport

		audit.read("arp-audit", map[string]any{}, &report)

		if !slices.Contains(report.Notes, want) || countNoLease(report.Findings) != 0 {
			t.Errorf("type %q: notes %q, findings %s", kind, report.Notes, kindsOf(report.Findings))
		}

		if missing := kind == ""; slices.Contains(report.Unchecked, kindNoLease) != missing {
			t.Errorf("type %q: unchecked = %q", kind, report.Unchecked)
		}
	}
}

func countNoLease(found []reportedFinding) int {
	count := 0

	for _, item := range found {
		if item.Kind == kindNoLease {
			count++
		}
	}

	return count
}

func TestArpAuditLeavesNoLeaseUncheckedOnMalformedAssignments(t *testing.T) {
	t.Parallel()

	for kind, data := range map[string]string{
		config.DHCPDnsmasq: "0 00:00:5e:00:53:03 192.0.2.10x workstation *\n",
		config.DHCPISC:     "lease 192.0.2.102 { binding state active; hardware ethernet 00:00:5e:00:53:03 }",
	} {
		audit := newAudit(t, locateConfig)
		audit.cfg.Global.LAN.DHCPRanges = []string{testDHCPRange}
		audit.cfg.Global.DHCP = config.DHCP{Type: kind, DB: writeLeaseFixture(t, kind, data)}
		audit.table("192.0.2.102 00:00:5e:00:53:03 eth0")

		var report arpReport

		audit.read("arp-audit", map[string]any{}, &report)

		if countNoLease(report.Findings) != 0 || !slices.Contains(report.Unchecked, kindNoLease) ||
			!strings.Contains(strings.Join(report.Notes, " "), "are not checked") {
			t.Errorf("%s: findings %s, unchecked %v, notes %v",
				kind, kindsOf(report.Findings), report.Unchecked, report.Notes)
		}
	}
}
