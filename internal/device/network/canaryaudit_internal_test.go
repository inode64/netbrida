package network

import (
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/inode64/netbrida/internal/canary"
)

// The canary listens on a reserved address; the monitoring host may connect to it.
const (
	canaryConfig = "global:\n  user: a\n  monitor:\n    canary: {addresses: [192.0.2.250], ports: [23, 445]}\n" +
		"  lan:\n    scanners: [" + canaryScanner + "]\n"
	canaryAddress  = "192.0.2.250"
	canaryIntruder = "192.0.2.50"
	canaryScanner  = "192.0.2.5"
	canaryRouted   = "198.51.100.7"
	canaryMAC      = "00:00:5e:00:53:50"
	canaryPort     = "sw-a port 5"
)

// canaryAudit is an audit whose monitor listens.
func canaryAudit(t *testing.T) *audit {
	t.Helper()

	audit := newAudit(t, canaryConfig)

	err := canary.Update(audit.cfg.Global.State, audit.clock, func(state *canary.State) {
		state.Listening = []string{canaryAddress + ":23", canaryAddress + ":445"}
	})
	if err != nil {
		t.Fatal(err)
	}

	return audit
}

func (a *audit) hit(source string, port, count int, ago time.Duration) canary.Hit {
	at := a.clock.Add(-ago)

	return canary.Hit{
		First:  at.Add(-time.Minute),
		Last:   at,
		Source: source,
		Local:  canaryAddress,
		Port:   port,
		Count:  count,
	}
}

// learned records what arp-audit learned of the host that connects: its address, its MAC address and the
// switch port it hangs on.
func (a *audit) learned(address string) {
	a.t.Helper()

	err := updateState(a.cfg.Global.State, func(state *lanState) {
		state.Pairs = append(state.Pairs, pair{
			FirstSeen: a.clock, LastSeen: a.clock, IP: address, MAC: canaryMAC, Interface: testInterface,
			Where: canaryPort,
		})
	})
	if err != nil {
		a.t.Fatal(err)
	}
}

func (a *audit) canaryReport(args map[string]any) canaryReport {
	a.t.Helper()

	var report canaryReport

	a.read("canary-audit", args, &report)

	return report
}

// intruded is an audit of a canary an intruder, the scanner and, two hours ago, a host beyond a router
// connected to; arp-audit recorded where a switch learned the MAC address of the intruder.
func intruded(t *testing.T) *audit {
	t.Helper()

	audit := canaryAudit(t)
	audit.table(canaryIntruder + " " + canaryMAC + " " + testInterface)

	hits := []canary.Hit{
		audit.hit(canaryIntruder, 445, 2, 10*time.Minute), audit.hit(canaryIntruder, 23, 1, 4*time.Minute),
		audit.hit(canaryScanner, 23, 1, 4*time.Minute), audit.hit(canaryRouted, 23, 1, 2*time.Hour),
	}

	err := canary.Update(audit.cfg.Global.State, audit.clock, func(state *canary.State) { state.Hits = hits })
	if err != nil {
		t.Fatal(err)
	}

	audit.learned(canaryIntruder)

	return audit
}

func TestCanaryAuditReportsWhoConnectedWithItsMACAndSwitchPort(t *testing.T) {
	t.Parallel()

	audit := intruded(t)

	report := audit.canaryReport(map[string]any{})
	if len(report.Findings) != 1 || report.Alerts != 1 || len(report.Hits) != 3 {
		t.Fatalf("report = %+v", report)
	}

	// One problem for the source whatever ports it tried; the scanner and the old connection are left out.
	found := report.Findings[0]
	if found.Problem != "canary|"+canaryIntruder || found.MAC != canaryMAC || found.Where != canaryPort ||
		!found.At.Equal(audit.clock.Add(-11*time.Minute)) ||
		!strings.HasPrefix(found.Detail, "connected to tcp/23 and tcp/445 of "+canaryAddress+", 3 times until ") ||
		!slices.Contains(report.Notes, "connections of "+canaryScanner+" left out: global.lan.scanners allows them") {
		t.Fatalf("finding = %+v\nnotes = %q", found, report.Notes)
	}
}

// A connection stays reported for recent, and a source beyond a router has no MAC address.
func TestCanaryAuditReportsAConnectionForRecent(t *testing.T) {
	t.Parallel()

	report := intruded(t).canaryReport(map[string]any{paramRecent: "3h"})
	if len(report.Findings) != 2 || report.Findings[0].IP != canaryRouted || report.Findings[0].MAC != "" ||
		!strings.HasPrefix(report.Findings[0].Detail, "connected to tcp/23 of "+canaryAddress+", once, ") {
		t.Fatalf("recent 3h = %+v", report.Findings)
	}
}

func TestCanaryAuditFailsWhenTheMonitorCouldNotListen(t *testing.T) {
	t.Parallel()

	audit := canaryAudit(t)
	audit.table()

	report := audit.canaryReport(map[string]any{})
	if len(report.Findings) != 0 || len(report.Notes) != 1 ||
		!strings.HasPrefix(
			report.Notes[0],
			"the monitor listened on "+canaryAddress+":23 and "+canaryAddress+":445 at ",
		) {
		t.Fatalf("listening = %+v", report)
	}

	const reason = "listen tcp 192.0.2.250:23: bind: address already in use"

	err := canary.Update(audit.cfg.Global.State, audit.clock, func(state *canary.State) {
		state.Listening, state.Error = []string{}, reason
	})
	if err != nil {
		t.Fatal(err)
	}

	output, err := audit.function("canary-audit", map[string]any{})
	if err == nil || !strings.Contains(err.Error(), reason) {
		t.Fatalf("not listening = %v\n%s", err, output)
	}

	// Without ports the configuration asks for no canary: what an earlier one left is no failure.
	audit.cfg.Global.Monitor.Canary.Ports = nil

	report = audit.canaryReport(map[string]any{})
	if !slices.Equal(report.Notes, []string{"global.monitor.canary lists no port: nothing listens"}) {
		t.Fatalf("no canary = %+v", report)
	}
}

// A link-local source comes with its interface, which neither the neighbour table nor arp-audit writes.
func TestCanaryAuditFindsALinkLocalSourceAndTellsOfAFlood(t *testing.T) {
	t.Parallel()

	const linkLocal = "fe80::5eff:fe00:5350"

	audit := canaryAudit(t)
	audit.table()

	audit.learned(linkLocal)

	err := canary.Update(audit.cfg.Global.State, audit.clock, func(state *canary.State) {
		state.Hits = []canary.Hit{audit.hit(linkLocal+"%"+testInterface, 23, 1, time.Minute)}
		state.Missed, state.MissedAt = 7, audit.clock.Add(-30*time.Minute)
	})
	if err != nil {
		t.Fatal(err)
	}

	report := audit.canaryReport(map[string]any{})
	if len(report.Findings) != 1 || report.Findings[0].MAC != canaryMAC || report.Findings[0].Where != canaryPort ||
		len(report.Notes) != 2 || !strings.HasPrefix(report.Notes[1], "connections were left out at ") {
		t.Fatalf("report = %+v", report)
	}

	// What the canary left out longer ago than recent is no news.
	report = audit.canaryReport(map[string]any{paramRecent: "10m"})
	if len(report.Notes) != 1 {
		t.Fatalf("notes = %q", report.Notes)
	}
}

// Another host may have the same link-local address on another interface: it is not the one that connected.
func TestCanaryAuditNamesTheLinkLocalSourceOfItsInterface(t *testing.T) {
	t.Parallel()

	const (
		linkLocal = "fe80::1"
		other     = "eth1"
	)

	audit := canaryAudit(t)
	audit.table()

	audit.learned(linkLocal)

	err := updateState(audit.cfg.Global.State, func(state *lanState) {
		state.add(observation{ip: netip.MustParseAddr(linkLocal), mac: testPrinterMAC, iface: other, where: ""},
			audit.clock)
	})
	if err != nil {
		t.Fatal(err)
	}

	err = canary.Update(audit.cfg.Global.State, audit.clock, func(state *canary.State) {
		state.Hits = []canary.Hit{audit.hit(linkLocal+"%"+testInterface, 23, 1, time.Minute)}
	})
	if err != nil {
		t.Fatal(err)
	}

	report := audit.canaryReport(map[string]any{})
	if len(report.Findings) != 1 || report.Findings[0].MAC != canaryMAC {
		t.Fatalf("findings = %+v; want the host on %s, %s", report.Findings, testInterface, canaryMAC)
	}
}

// The switch port is the last one the MAC address was learned on, not that of the highest address it had.
func TestCanaryAuditGivesTheLatestSwitchPort(t *testing.T) {
	t.Parallel()

	audit := intruded(t)

	err := updateState(audit.cfg.Global.State, func(state *lanState) {
		state.Pairs = []pair{
			{
				FirstSeen: audit.clock.Add(-48 * time.Hour), LastSeen: audit.clock, IP: canaryIntruder, MAC: canaryMAC,
				Interface: testInterface, Where: testPrinterAt,
			},
			{
				FirstSeen: audit.clock.Add(
					-480 * time.Hour,
				),
				LastSeen:  audit.clock.Add(-400 * time.Hour),
				IP:        "192.0.2.77",
				MAC:       canaryMAC,
				Interface: testInterface,
				Where:     "sw-b gi2",
			},
		}
	})
	if err != nil {
		t.Fatal(err)
	}

	report := audit.canaryReport(map[string]any{})
	if len(report.Findings) != 1 || report.Findings[0].Where != testPrinterAt {
		t.Fatalf("findings = %+v; want the port of today", report.Findings)
	}
}

func TestCanaryAuditNamesEachDestinationInOneAlert(t *testing.T) {
	t.Parallel()

	audit := intruded(t)

	err := canary.Update(audit.cfg.Global.State, audit.clock, func(state *canary.State) {
		state.Hits[1].Local = "192.0.2.251"
	})
	if err != nil {
		t.Fatal(err)
	}

	report := audit.canaryReport(map[string]any{})
	want := "connected to tcp/445 of " + canaryAddress + " and tcp/23 of 192.0.2.251, 3 times until "

	if len(report.Findings) != 1 || report.Findings[0].Problem != "canary|"+canaryIntruder ||
		!strings.HasPrefix(report.Findings[0].Detail, want) {
		t.Fatalf("findings = %+v", report.Findings)
	}
}

func TestCanaryAuditOmitsPreviousListenersWhenDisabled(t *testing.T) {
	t.Parallel()

	audit := intruded(t)
	audit.cfg.Global.Monitor.Canary.Ports = nil

	report := audit.canaryReport(map[string]any{})
	if len(report.Listening) != 0 || len(report.Findings) != 1 {
		t.Fatalf("listening = %v, findings = %v", report.Listening, report.Findings)
	}
}
