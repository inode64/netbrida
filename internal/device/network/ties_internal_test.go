package network

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/transport/snmpclient"
	"github.com/inode64/netbrida/internal/transport/snmpclient/snmpfake"
)

// Three switches whose links LLDP does not tell. The hosts of the tests, as the index of a forwarding table has them.
const (
	tieSwitch   = "sw-c"
	tieAddress  = "192.0.2.26"
	tieDevices  = "  " + tieSwitch + ": {address: " + tieAddress + ", type: switch}\n"
	tieHost     = "0.0.94.0.83.2"
	tieNeighbor = "0.0.94.0.83.3"
)

// learnedOn is a switch without LLDP that learned macs on port.
func learnedOn(port string, macs ...string) *snmpfake.Agent {
	values := map[string]string{dot1dBasePortIfIndex + "." + port: port, ifName + "." + port: `"gi` + port + `"`}
	for _, mac := range macs {
		values[dot1qTpFdbPort+".1."+mac] = port
	}

	return snmpfake.With(values)
}

// sw-b is in the middle, with the device on its gi2: sw-a gi1 and sw-c gi3 lead to it and hold as many addresses.
func TestContainFindsTheDeviceOnTheMiddleSwitchOfThree(t *testing.T) {
	t.Parallel()

	const first, last = "{switch: sw-a, port: gi1}", "{switch: sw-c, port: gi3}"

	for uplinks, refused := range map[string]string{
		"": "which hold as many MAC addresses", first: "which hold as many MAC addresses", first + ", " + last: "",
	} {
		test := newContainmentOf(t, "  lan: {uplinks: ["+uplinks+"]}\n", tieDevices)
		test.agents[testSwitchAddress] = learnedOn("1", tieHost)
		test.agents[testSwitchBAddress] = learnedOn("2", tieHost)
		test.agents[tieAddress] = learnedOn("3", tieHost)

		output, err := test.contain(config.LevelRead, map[string]any{paramMAC: resolveMAC})
		if refused != "" {
			test.wantRefused(err, refused)
		} else if err != nil || !strings.Contains(output, "hangs from sw-b port gi2") {
			t.Errorf("uplinks [%s]: contain = %v\n%s", uplinks, err, output)
		}
	}
}

// The other host of the port ties on three switches: it loses the network with the port all the same.
func TestContainTellsAHostOfThePortThatTies(t *testing.T) {
	t.Parallel()

	test := newContainmentOf(t, "", tieDevices)
	test.agents[testSwitchAddress] = learnedOn("1", tieNeighbor, "0.0.94.0.83.7")
	test.agents[testSwitchBAddress] = learnedOn("2", tieNeighbor, tieHost)
	test.agents[tieAddress] = learnedOn("3", tieNeighbor, "0.0.94.0.83.8")

	output, err := test.contain(config.LevelRead, map[string]any{paramMAC: resolveMAC})
	if err != nil || !strings.Contains(output, containThird) {
		t.Fatalf("contain = %v; want %s told\n%s", err, containThird, output)
	}
}

// tiedAudit is an audit of sw-a, whose gi1 leads to sw-b and is listed so, and of sw-b; lan adds to global.lan.
func tiedAudit(t *testing.T, lan string) *audit {
	t.Helper()

	return newAudit(t, "global:\n  user: a\n  snmp: {community: "+testCommunity+"}\n"+
		"  lan:\n    uplinks: [{switch: sw-a, port: gi1}]\n"+lan+containSwitches)
}

func TestArpAuditTellsANewDeviceTheUplinkLearnedToo(t *testing.T) {
	t.Parallel()

	audit := tiedAudit(t, "")
	audit.agents = map[string]*snmpfake.Agent{
		testSwitchAddress: learnedOn("4", "0.0.94.0.83.4"), testSwitchBAddress: learnedOn("2", tieNeighbor),
	}
	audit.table()
	audit.report()

	audit.clock = audit.clock.Add(10 * time.Minute)

	second := learnedOn("4", "0.0.94.0.83.4")
	second.Variables = append(second.Variables, learnedOn("1", tieHost).Variables...)
	audit.agents[testSwitchAddress], audit.agents[testSwitchBAddress] = second, learnedOn("2", tieHost)

	if found := problemsOf(audit.report().Findings); !slices.Contains(found, "warning new-device|"+resolveMAC) {
		t.Fatalf("findings %q; want the new device of sw-b gi2", found)
	}
}

// While two ports tie, a host on one of them is on its port.
func TestArpAuditTakesAHostThatTiesForOneOnItsPort(t *testing.T) {
	t.Parallel()

	for port, alert := range map[string]bool{containPortB: false, "gi9": true} {
		audit := newAudit(t, containGlobal+"  lan:\n    hosts: [{ip: "+resolveIP+", mac: '"+resolveMAC+
			"', switch: sw-b, port: "+port+"}]\n"+containSwitches)
		audit.agents = map[string]*snmpfake.Agent{
			testSwitchAddress: learnedOn("1", tieHost), testSwitchBAddress: learnedOn("2", tieHost),
		}
		audit.table(resolveIP + " " + resolveMAC + " eth0")
		audit.answers = []string{resolveIP + " " + resolveMAC + " eth0"}

		found := problemsOf(audit.report().Findings)
		if slices.Contains(found, "alert host-port|"+resolveIP+"|"+resolveMAC) != alert {
			t.Errorf("host of sw-b %s: findings %q; want host-port: %t", port, found, alert)
		}
	}
}

// The ports of a switch whose LLDP table is cut are not told, but the hosts it learned are there.
func TestArpAuditSeesAHostOfASwitchWithoutItsNeighbors(t *testing.T) {
	t.Parallel()

	audit := tiedAudit(t, "    hosts: [{ip: "+resolveIP+", mac: '"+resolveMAC+"'}]\n")
	audit.agents = map[string]*snmpfake.Agent{testSwitchAddress: learnedOn("1", tieHost)}
	audit.table()

	var report arpReport

	audit.deaf("arp-audit", always, lldpRemEntry, "", &report)

	if len(report.Unanswered) != 1 || len(report.Findings) != 0 {
		t.Fatalf("unanswered %q, findings %q; want sw-a and none", report.Unanswered, problemsOf(report.Findings))
	}
}

// The ARP table that tells the gateway is not read: the port of its MAC address is not proposed.
func TestContainRefusesWhileAnARPTableIsNotRead(t *testing.T) {
	t.Parallel()

	test := newContainment(t, "  lan: {gateways: ["+resolveIP+"]}\n")
	test.deafRoot = ipNetToPhysicalPhysAddress

	_, err := test.contain(config.LevelWrite, map[string]any{
		paramMAC: resolveMAC, paramConfirm: resolveSwitchB + " " + containPortB,
	})
	test.wantRefused(err, "was not read whole")

	if len(test.calls) != 0 {
		t.Fatalf("port-state was called: %q", test.calls)
	}
}

// An agent that answers without the tables, as one limited to the system group, tells no more than one that is cut.
func TestFleetTakesNoTablesForNotRead(t *testing.T) {
	t.Parallel()

	for name, agent := range map[string]*snmpfake.Agent{
		"nothing": snmpfake.With(map[string]string{sysUpTime: "1"}),
		"types":   snmpfake.With(map[string]string{ifType + ".1": "6"}),
	} {
		if text, _, unread := ports(t.Context(), agent); !unread {
			t.Errorf("ports of a switch with %s = %q, read", name, text)
		}
	}

	only := &snmpfake.Agent{Variables: []snmpclient.Variable{
		variable(ifType+".1", snmpclient.TagInteger, "53"), variable(ifAdminStatus+".1", snmpclient.TagInteger, "1"),
		variable(ifOperStatus+".1", snmpclient.TagInteger, "1"),
	}}
	if text, _, unread := ports(t.Context(), only); unread || text != "ports: no Ethernet ports" {
		t.Errorf("a switch with a VLAN interface alone = %q, unread %t", text, unread)
	}
}

// An uplink sees traffic from across the LAN. It cannot tell that a station moved or replace its last access port.
func TestArpAuditTracksMovesBetweenAccessPortsAcrossAnUplinkSighting(t *testing.T) {
	t.Parallel()

	audit := tiedAudit(t, "")
	audit.agents = map[string]*snmpfake.Agent{
		testSwitchAddress: learnedOn("1", tieNeighbor), testSwitchBAddress: learnedOn("2", tieHost),
	}
	audit.table(resolveIP + " " + resolveMAC + " eth0")
	audit.report()

	audit.clock = audit.clock.Add(time.Minute)
	audit.agents[testSwitchAddress] = learnedOn("1", tieHost)
	audit.agents[testSwitchBAddress] = learnedOn("2", tieNeighbor)

	report := audit.report()
	if len(report.Stations) != 1 || report.Stations[0].Where != "" ||
		slices.ContainsFunc(report.Findings, func(item reportedFinding) bool { return item.Kind == kindMoved }) {
		t.Fatalf("seen only on the uplink: stations %+v, findings %+v", report.Stations, report.Findings)
	}

	audit.clock = audit.clock.Add(time.Minute)
	audit.agents[testSwitchBAddress] = learnedOn("3", tieHost)

	report = audit.report()
	if !slices.ContainsFunc(report.Findings, func(item reportedFinding) bool {
		return item.Kind == kindMoved && item.Where == "sw-b gi3" && item.Detail == "was on sw-b gi2"
	}) {
		t.Fatalf("move to another access port: %+v", report.Findings)
	}
}

// Learning a watched host on the way to its switch does not establish which access port it uses.
func TestArpAuditWaitsForAnAccessPortToCheckAHost(t *testing.T) {
	t.Parallel()

	audit := tiedAudit(t, "    hosts: [{ip: "+resolveIP+", mac: '"+resolveMAC+"', switch: sw-b, port: gi2}]\n")
	audit.table(resolveIP + " " + resolveMAC + " eth0")
	audit.agents = map[string]*snmpfake.Agent{
		testSwitchAddress: learnedOn("1", tieHost), testSwitchBAddress: learnedOn("2", tieNeighbor),
	}

	report := audit.report()
	if report.Alerts != 0 || !slices.Equal(report.Unchecked, []string{kindHostPort}) {
		t.Errorf("uplink alone: findings %+v, unchecked %q", report.Findings, report.Unchecked)
	}

	audit.agents[testSwitchAddress] = learnedOn("4", tieHost)
	audit.agents[testSwitchBAddress] = learnedOn("2")

	report = audit.report()
	if report.Alerts != 0 || !slices.Equal(report.Unchecked, []string{kindHostPort}) {
		t.Errorf("no table on the expected switch: findings %+v, unchecked %q", report.Findings, report.Unchecked)
	}

	audit.agents[testSwitchAddress] = learnedOn("1", tieHost)
	audit.agents[testSwitchBAddress] = learnedOn("3", tieHost)

	report = audit.report()
	if report.Alerts != 1 || report.Findings[0].Kind != kindHostPort || report.Findings[0].Where != "sw-b gi3" ||
		len(report.Unchecked) != 0 {
		t.Errorf("wrong access port: findings %+v, unchecked %q", report.Findings, report.Unchecked)
	}

	audit.agents[testSwitchBAddress] = learnedOn("2", tieHost)

	report = audit.report()
	if report.Alerts != 0 || len(report.Unchecked) != 0 {
		t.Errorf("expected access port: findings %+v, unchecked %q", report.Findings, report.Unchecked)
	}
}

func TestArpAuditStopsUsingAStoredPortOnceListedAsAnUplink(t *testing.T) {
	t.Parallel()

	for _, check := range []struct{ command, port string }{
		{"arp-audit", containPortB}, {"arp-audit", "2"}, {"arp-watch", containPortB}, {learnName, "2"},
	} {
		t.Run(check.command+"/"+check.port, func(t *testing.T) {
			t.Parallel()

			checkStoredUplink(t, check.command, check.port)
		})
	}
}

func checkStoredUplink(t *testing.T, command, port string) {
	t.Helper()

	audit := tiedAudit(t, "")
	audit.agents = map[string]*snmpfake.Agent{
		testSwitchAddress: learnedOn("1", tieNeighbor), testSwitchBAddress: learnedOn("2", tieHost),
	}
	audit.table(resolveIP + " " + resolveMAC + " eth0")
	audit.report()

	_, err := audit.learn(map[string]any{paramDuration: "0s"})
	if err != nil {
		t.Fatal(err)
	}

	lan := &audit.cfg.Global.LAN
	lan.Uplinks = append(lan.Uplinks, config.Uplink{Switch: resolveSwitchB, Port: port})
	audit.clock = audit.clock.Add(time.Minute)

	if command == learnName {
		_, err = audit.learn(map[string]any{paramDuration: "0s"})
		if err != nil {
			t.Fatal(err)
		}
	} else {
		var captured arpReport

		audit.played[testInterface] = nil
		audit.read(command, map[string]any{}, &captured)
	}

	state, err := loadState(audit.cfg.Global.State)
	if err != nil {
		t.Fatal(err)
	}

	if len(state.Pairs) != 1 || len(state.Devices) != 1 || len(state.Known) != 1 ||
		state.placeOf(resolveMAC) != "" || state.Known[0].Where != "" {
		t.Errorf("%v: pairs %+v, devices %+v, inventory %+v", port, state.Pairs, state.Devices, state.Known)
	}

	audit.clock = audit.clock.Add(time.Minute)
	audit.agents[testSwitchAddress] = learnedOn("4", tieHost)

	report := audit.report()
	if len(report.Stations) != 1 || report.Stations[0].Where != "sw-a gi4" || len(report.Findings) != 0 {
		t.Errorf("first access port after %v: %+v, findings %+v", port, report.Stations, report.Findings)
	}
}
