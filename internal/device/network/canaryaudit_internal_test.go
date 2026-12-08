package network

import (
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

// canaryAudit is an audit whose monitor listens and took the hits.
func canaryAudit(t *testing.T, configText string, hits ...canary.Hit) *audit {
	t.Helper()

	audit := newAudit(t, configText)

	err := canary.Update(audit.cfg.Global.State, audit.clock, func(state *canary.State) {
		state.Listening = []string{canaryAddress + ":23", canaryAddress + ":445"}
		state.Hits = hits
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

func (a *audit) canaryReport(args map[string]any) canaryReport {
	a.t.Helper()

	args[paramJSON] = true

	output, err := a.function("canary-audit", args)
	if err != nil {
		a.t.Fatalf("%v\n%s", err, output)
	}

	var report canaryReport

	decode(a.t, output, &report)

	return report
}

// intruded is an audit of a canary an intruder, the scanner and, two hours ago, a host beyond a router
// connected to; arp-audit recorded where a switch learned the MAC address of the intruder.
func intruded(t *testing.T) *audit {
	t.Helper()

	audit := canaryAudit(t, canaryConfig)
	audit.table(canaryIntruder + " " + canaryMAC + " " + testInterface)

	hits := []canary.Hit{
		audit.hit(canaryIntruder, 445, 2, 10*time.Minute), audit.hit(canaryIntruder, 23, 1, 4*time.Minute),
		audit.hit(canaryScanner, 23, 1, 4*time.Minute), audit.hit(canaryRouted, 23, 1, 2*time.Hour),
	}

	err := canary.Update(audit.cfg.Global.State, audit.clock, func(state *canary.State) { state.Hits = hits })
	if err != nil {
		t.Fatal(err)
	}

	err = updateState(audit.cfg.Global.State, func(state *lanState) {
		state.Pairs = append(state.Pairs, pair{
			FirstSeen: audit.clock, LastSeen: audit.clock, IP: canaryIntruder, MAC: canaryMAC,
			Interface: testInterface, Where: canaryPort,
		})
	})
	if err != nil {
		t.Fatal(err)
	}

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

	audit := canaryAudit(t, canaryConfig)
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

	audit := canaryAudit(t, canaryConfig)
	audit.table()

	err := updateState(audit.cfg.Global.State, func(state *lanState) {
		state.Pairs = append(state.Pairs, pair{
			FirstSeen: audit.clock, LastSeen: audit.clock, IP: linkLocal, MAC: canaryMAC, Interface: testInterface,
			Where: canaryPort,
		})
	})
	if err != nil {
		t.Fatal(err)
	}

	err = canary.Update(audit.cfg.Global.State, audit.clock, func(state *canary.State) {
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
