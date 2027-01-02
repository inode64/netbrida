package network

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/transport/snmpclient"
	"github.com/inode64/netbrida/internal/transport/snmpclient/snmpfake"
)

const loopConfig = `global:
  user: admin
  password: Secret123
  snmp:
    community: fixture-ro
devices:
  sw-a:
    address: 192.0.2.20
    type: switch
  sw-b:
    address: 192.0.2.25
    type: switch
`

// The address of sw-a, and FDB indexes of its forwarding table: VLAN 1 and a MAC address.
const (
	testSwitchAddress = "192.0.2.20"
	fdbPrinter        = dot1qTpFdbPort + ".1.0.0.94.0.83.1"
	fdbLaptop         = dot1qTpFdbPort + ".1.0.0.94.0.83.2"
	fdbOwn            = dot1qTpFdbPort + ".1.0.0.94.0.83.254"
)

// loopSwitchA is a switch with ports gi1, gi2, gi3 and gi24, all up and forwarding, sw-b behind gi24 by
// LLDP, a printer on gi1, a laptop on gi2 and this host's MAC address learned through gi24; every counter
// reads 1000.
func loopSwitchA() *snmpfake.Agent { return snmpfake.With(loopValuesA()) }

// loopValuesA are the objects of loopSwitchA.
func loopValuesA() map[string]string {
	values := map[string]string{sysUpTime: "1000", stpTopChanges: "3", stpSinceChange: "8640000"}

	for _, port := range []string{"1", "2", "3", "24"} {
		values[dot1dBasePortIfIndex+"."+port] = port
		values[ifName+"."+port] = `"gi` + port + `"`
		values[ifOperStatus+"."+port] = statusUp
		values[stpPortEnable+"."+port] = "1"
		values[stpPortState+"."+port] = "5"

		for _, counter := range loopCounters() {
			values[counter+"."+port] = "1000"
		}
	}

	values[lldpRemSysName+".0.24.1"] = `"sw-b"`
	values[lldpRemPortDesc+".0.24.1"] = firstPortName
	values[fdbPrinter], values[fdbLaptop], values[fdbOwn] = "1", "2", "24"

	return values
}

func newLoopAudit(t *testing.T) (*audit, *snmpfake.Agent) {
	t.Helper()

	audit := newAudit(t, loopConfig)
	agent := loopSwitchA()
	audit.agents = map[string]*snmpfake.Agent{testSwitchAddress: agent}

	return audit, agent
}

func TestLoopAuditOfAQuietSwitchFindsNothing(t *testing.T) {
	t.Parallel()

	audit, agent := newLoopAudit(t)
	audit.between = func() {
		agent.Set(sysUpTime, "2000")
		agent.Set(ifHCInBroadcastPkts+".1", "1010")
		agent.Set(ifHCOutBroadcastPkts+".1", "1400")
	}

	output, err := audit.loops(map[string]any{paramStrict: true, paramWarnings: true, "ports": true})
	if err != nil {
		t.Fatalf("quiet switch = %v\n%s", err, output)
	}

	for _, want := range []string{
		"no answer from sw-b",
		"sw-a    gi1   up     forwarding  1.0         40.0         0.0         0.0          -",
		"sw-a    gi24  up     forwarding  0.0         0.0          0.0         0.0          sw-b gi1",
		"no finding\n0 alerts, 0 warnings",
	} {
		if !strings.Contains(output, want) {
			t.Errorf("missing %q in\n%s", want, output)
		}
	}
}

// flapping moves the laptop between gi3 and gi2 at each reading, as a loop does.
func flapping(agent *snmpfake.Agent) func() {
	port := "2"

	return func() {
		port = map[string]string{"2": "3", "3": "2"}[port]
		agent.Set(fdbLaptop, port)
	}
}

// During the interval gi1 sends back almost every broadcast it gets, gi2 floods, the laptop keeps moving between
// gi2 and gi3 and the spanning tree changes; gi24 is as busy as gi1, but toward a switch.
func TestLoopAuditFindsAReflectionAStormAndAFlap(t *testing.T) {
	t.Parallel()

	audit, agent := newLoopAudit(t)
	flap := flapping(agent)
	audit.between = func() {
		agent.Set(sysUpTime, "2000")
		agent.Set(ifHCInBroadcastPkts+".1", "1260")
		agent.Set(ifHCOutBroadcastPkts+".1", "1270")
		agent.Set(ifHCInBroadcastPkts+".2", "7000")
		agent.Set(ifHCInBroadcastPkts+".24", "1260")
		agent.Set(ifHCOutBroadcastPkts+".24", "1270")
		agent.Set(stpTopChanges, "4")
		flap()
	}

	output, err := audit.loops(map[string]any{paramStrict: true})

	for _, want := range []string{
		"alert     reflection  -   -                  -         -          sw-a gi1",
		"26.0 broadcasts/s in, 27.0 out",
		"alert     storm       -   -                  -         -          sw-a gi2",
		"alert     mac-flap    -   00:00:5e:00:53:02  -         -          sw-a gi3",
		"was on gi2 a moment before",
		"alert     topology    -   -                  -         -          sw-a",
		"4 alerts, 0 warnings",
	} {
		if !strings.Contains(output, want) {
			t.Errorf("missing %q in\n%s", want, output)
		}
	}

	if strings.Contains(output, "sw-a gi24") || !errors.Is(err, action.ErrFindings) {
		t.Errorf("loop-audit = %v; gi24 has a neighbor\n%s", err, output)
	}
}

// STP is off on gi1, broken on gi3 and blocking on gi24; gi2 is down, so its state is no news. The tree
// changed five minutes ago.
func TestLoopAuditReadsTheSpanningTree(t *testing.T) {
	t.Parallel()

	audit, agent := newLoopAudit(t)
	agent.Set(stpPortEnable+".1", stpPortDisabled)
	agent.Set(stpPortState+".1", stpDisabled)
	agent.Set(ifOperStatus+".2", "2")
	agent.Set(stpPortState+".2", stpDisabled)
	agent.Set(stpPortState+".3", stpBroken)
	agent.Set(stpPortState+".24", stpBlocking)
	agent.Set(stpSinceChange, "30000")

	output, err := audit.loops(map[string]any{paramStrict: true})

	for _, want := range []string{
		"alert     stp-broken    -   -    -         -          sw-a gi3",
		"warning   stp-off       -   -    -         -          sw-a",
		"STP off on 1 of 3 ports that are up: nothing stops a loop",
		"warning   topology      -   -    -         -          sw-a",
		"the spanning tree changed 5m0s ago (3 changes since the switch started)",
		"info      stp-blocking  -   -    -         -          sw-a gi24",
	} {
		if !strings.Contains(output, want) {
			t.Errorf("missing %q in\n%s", want, output)
		}
	}

	if !errors.Is(err, action.ErrFindings) || !strings.Contains(err.Error(), "1 alerts") {
		t.Errorf("strict error = %v; want the broken port only", err)
	}
}

// sw-a has gi27 and gi28 up in port-channel 1, on which STP runs, and reads STP off on them, as a TP-Link
// SG3428 does. Where ifStackTable or the LAG column of TP-Link tells the members, they are covered; with
// neither, or with STP off on the port-channel too, they count as STP off.
func TestLoopAuditTakesTheMembersOfAnAggregationWithSTP(t *testing.T) {
	t.Parallel()

	stack := map[string]string{
		ifStackStatus + ".0.32769": "1", ifStackStatus + ".32769.27": "1",
		ifStackStatus + ".32769.28": "1",
	}
	tplink := map[string]string{
		tplinkPortLAG + ".1": `"---"`, tplinkPortLAG + ".27": `"LAG1"`,
		tplinkPortLAG + ".28": `"LAG1"`, tplinkPortLAG + ".32769": `"---"`,
	}

	for _, test := range []struct {
		members    map[string]string
		name, want string
		channelOff bool
	}{
		{members: stack, name: "ifStackTable", want: "", channelOff: false},
		{members: tplink, name: "TP-Link", want: "", channelOff: false},
		{members: nil, name: "no members", want: "STP off on 2 of 7 ports that are up", channelOff: false},
		{members: tplink, name: "port-channel off", want: "STP off on 3 of 7 ports that are up", channelOff: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			audit := newAudit(t, loopConfig)
			audit.agents = map[string]*snmpfake.Agent{
				testSwitchAddress: snmpfake.With(aggregationValues(test.members, test.channelOff)),
			}

			output, err := audit.loops(map[string]any{})
			if err != nil || (test.want == "") == strings.Contains(output, "stp-off") ||
				!strings.Contains(output, test.want) {
				t.Fatalf("members of port-channel 1 = %v; want %q in\n%s", err, test.want, output)
			}
		})
	}
}

// aggregationValues are the objects of loopSwitchA with gi27 and gi28 up in port-channel 1, all three
// reading STP off unless channelOff is false, which turns it on in the port-channel, and the given members.
func aggregationValues(members map[string]string, channelOff bool) map[string]string {
	values := loopValuesA()

	for port, name := range map[string]string{"27": "gi27", "28": "gi28", "32769": "port-channel 1"} {
		values[dot1dBasePortIfIndex+"."+port] = port
		values[ifName+"."+port] = `"` + name + `"`
		values[ifOperStatus+"."+port] = statusUp
		values[stpPortEnable+"."+port], values[stpPortState+"."+port] = stpPortDisabled, stpDisabled

		for _, counter := range loopCounters() {
			values[counter+"."+port] = "1000"
		}
	}

	if !channelOff {
		values[stpPortEnable+".32769"], values[stpPortState+".32769"] = "1", "5"
	}

	maps.Copy(values, members)

	return values
}

// This host's MAC address is first learned on gi3, its way to this host; on gi2 later it is a loop or
// someone using it, unless the configuration names gi2 an uplink.
func TestLoopAuditKnowsTheWayTowardThisHost(t *testing.T) {
	t.Parallel()

	audit, agent := newLoopAudit(t)
	agent.Set(fdbOwn, "3")

	output, err := audit.loops(nil)
	if err != nil || !strings.Contains(output, "no finding") {
		t.Fatalf("baseline = %v\n%s", err, output)
	}

	agent.Set(fdbOwn, "2")

	output, err = audit.loops(map[string]any{paramStrict: true})
	if !errors.Is(err, action.ErrFindings) ||
		!strings.Contains(output, "alert     own-mac  -   00:00:5e:00:53:fe  -         -          sw-a gi2") {
		t.Fatalf("own MAC address elsewhere = %v\n%s", err, output)
	}

	audit.cfg.Global.LAN.Uplinks = []config.Uplink{{Switch: testSwitchA, Port: containPortB}}

	output, err = audit.loops(map[string]any{paramStrict: true})
	if err != nil || !strings.Contains(output, "no finding") {
		t.Fatalf("uplink of the configuration = %v\n%s", err, output)
	}
}

// The first run finds this host's MAC address on gi3 and then on gi2: neither is the way toward this host,
// on that run or later.
func TestLoopAuditTakesNoWayFromAFirstRunOnSeveralPorts(t *testing.T) {
	t.Parallel()

	audit, agent := newLoopAudit(t)
	agent.Set(fdbOwn, "3")

	audit.between = func() { agent.Set(fdbOwn, "2") }

	output, err := audit.loops(nil)
	if err != nil || strings.Count(output, "own-mac") != 2 {
		t.Fatalf("first run = %v\n%s", err, output)
	}

	audit.between = func() {}

	output, err = audit.loops(map[string]any{paramStrict: true})
	if !errors.Is(err, action.ErrFindings) || strings.Count(output, "own-mac") != 1 ||
		!strings.Contains(output, "00:00:5e:00:53:fe  -         -          sw-a gi2") ||
		!strings.Contains(output, "global.lan.uplinks names the way toward this host") {
		t.Fatalf("later run = %v\n%s", err, output)
	}
}

// sw-a has a port-channel up that its forwarding table never names, as a TP-Link SG3428: the table puts
// the addresses learned there on access ports, where the laptop and this host's address seem to move. With
// the port-channel down the table is taken again.
func TestLoopAuditTakesNoTableThatNeverNamesItsPortChannel(t *testing.T) {
	t.Parallel()

	values := loopValuesA()
	values[dot1dBasePortIfIndex+".32769"] = "32769"
	values[ifName+".32769"] = `"port-channel 1"`
	values[ifOperStatus+".32769"] = statusUp
	values[fdbOwn] = "3"

	audit, agent := newAudit(t, loopConfig), snmpfake.With(values)
	audit.agents = map[string]*snmpfake.Agent{testSwitchAddress: agent}

	flap := flapping(agent)
	audit.between = func() {
		flap()
		agent.Set(fdbOwn, "2")
	}

	output, err := audit.loops(map[string]any{paramStrict: true})
	if err != nil || strings.Contains(output, "mac-flap") || strings.Contains(output, "own-mac") ||
		!strings.Contains(output, "sw-a: the forwarding table never names port-channel 1, a link aggregation, "+
			"and puts the addresses learned there on other ports: not used: MAC flapping not checked") {
		t.Fatalf("table without its port-channel = %v\n%s", err, output)
	}

	agent.Set(ifOperStatus+".32769", "2")
	agent.Set(fdbLaptop, "2")

	flap = flapping(agent)

	output, err = audit.loops(map[string]any{paramStrict: true})
	if !errors.Is(err, action.ErrFindings) ||
		!strings.Contains(output, "alert     mac-flap  -   00:00:5e:00:53:02  -         -          sw-a gi3") {
		t.Fatalf("port-channel down = %v\n%s", err, output)
	}
}

// Phones make up their MAC address and roam between access points, so theirs moving alone is no loop; those of
// virtual machines and of the hosts of the configuration are made up too, and one that moves may be stolen. Another
// station is read twice more: in a loop it keeps moving, and one that changed access point stays.
func TestLoopAuditTellsARoamingStationFromALoop(t *testing.T) {
	t.Parallel()

	const (
		phone   = dot1qTpFdbPort + ".1.206.0.94.0.83.1"
		virtual = dot1qTpFdbPort + ".1.82.84.0.0.83.2"
		host    = dot1qTpFdbPort + ".1.202.0.94.0.83.3"
		gone    = "0"
	)

	withHost := strings.Replace(loopConfig, "devices:\n",
		"  lan:\n    hosts:\n      - ip: 192.0.2.9\n        mac: 'ca:00:5e:00:53:03'\ndevices:\n", 1)
	once := []string{"3", "3", "3"}

	for name, test := range map[string]struct {
		// moved are the ports of each address in the readings after the first one.
		moved    map[string][]string
		severity string
		readings int
	}{
		"phone":                      {map[string][]string{phone: once}, severityWarning, 1},
		"laptop":                     {map[string][]string{fdbLaptop: once}, severityWarning, 3},
		"phone and laptop":           {map[string][]string{phone: once, fdbLaptop: once}, severityWarning, 3},
		"laptop that moves back":     {map[string][]string{fdbLaptop: {"3", "2", "3"}}, severityAlert, 3},
		"laptop that moves at last":  {map[string][]string{fdbLaptop: {"3", "3", "1"}}, severityAlert, 3},
		"laptop not in the last one": {map[string][]string{fdbLaptop: {"3", "3", gone}}, severityAlert, 3},
		"phone and looping laptop":   {map[string][]string{phone: once, fdbLaptop: {"3", "2", "3"}}, severityAlert, 3},
		"virtual machine":            {map[string][]string{virtual: once}, severityAlert, 1},
		"host of the config":         {map[string][]string{host: once}, severityAlert, 1},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			values := loopValuesA()
			for _, entry := range []string{phone, virtual, host} {
				values[entry] = "2"
			}

			audit, agent := newAudit(t, withHost), snmpfake.With(values)
			audit.agents = map[string]*snmpfake.Agent{testSwitchAddress: agent}

			readings := 0
			audit.between = func() {
				for entry, ports := range test.moved {
					agent.Set(entry, ports[readings])
				}

				readings++
			}

			output, err := audit.loops(map[string]any{})
			if err != nil || strings.Count(output, "mac-flap") != len(test.moved) ||
				strings.Count(output, "\n"+test.severity+" ") != len(test.moved) {
				t.Fatalf("moved %v = %v\n%s", test.moved, err, output)
			}

			if readings != test.readings {
				t.Errorf("read %d times after the first one, want %d", readings, test.readings)
			}
		})
	}
}

func TestLoopAuditWarnsOfABridgeOfThisHostWithoutSTP(t *testing.T) {
	t.Parallel()

	audit, _ := newLoopAudit(t)

	for file, text := range map[string]string{
		"class/net/br0/bridge/stp_state": "0\n", "class/net/br0/brif/eth0": "", "class/net/br0/brif/eth1": "",
		"class/net/br1/bridge/stp_state": "1\n", "class/net/br1/brif/eth2": "", "class/net/br1/brif/eth3": "",
		"class/net/br2/bridge/stp_state": "0\n", "class/net/br2/brif/eth4": "",
		"class/net/eth0/mtu": "1500\n",
	} {
		name := filepath.Join(audit.sys, file)

		err := os.MkdirAll(filepath.Dir(name), 0o700)
		if err == nil {
			err = os.WriteFile(name, []byte(text), 0o600)
		}

		if err != nil {
			t.Fatal(err)
		}
	}

	output, err := audit.loops(map[string]any{paramStrict: true, paramWarnings: true})
	if !errors.Is(err, action.ErrFindings) || strings.Count(output, "host-bridge") != 1 ||
		!strings.Contains(output, "STP off on a bridge of eth0, eth1") {
		t.Fatalf("host bridges = %v\n%s", err, output)
	}
}

func TestLoopAuditTellsWhatARestartLeavesUnchecked(t *testing.T) {
	t.Parallel()

	audit, agent := newLoopAudit(t)
	audit.between = func() { agent.Set(sysUpTime, "10") }

	var report loopReport

	audit.read("loop-audit", map[string]any{}, &report)

	if !slices.Equal(report.Unchecked, []string{kindStorm, kindMulticast, kindReflection}) {
		t.Fatalf("unchecked = %q, notes %q", report.Unchecked, report.Notes)
	}
}

func TestLoopAuditNotesWhatItCannotMeasure(t *testing.T) {
	t.Parallel()

	audit, agent := newLoopAudit(t)
	agent.Set(fdbPrinter, "0")
	agent.Set(fdbLaptop, "0")
	agent.Set(fdbOwn, "0")

	audit.between = func() {
		agent.Set(sysUpTime, "10")
		agent.Set(ifHCInBroadcastPkts+".2", "90000")
	}

	output, err := audit.loops(map[string]any{paramStrict: true})
	if err != nil || !strings.Contains(output, "sw-a: the agent restarted during the interval") ||
		!strings.Contains(output, "sw-a: no forwarding table by SNMP: MAC flapping not checked") {
		t.Fatalf("unmeasured = %v\n%s", err, output)
	}

	audit.agents = map[string]*snmpfake.Agent{}

	_, err = audit.loops(nil)
	if !errors.Is(err, errNoAnswer) {
		t.Errorf("no switch answering error = %v; want errNoAnswer", err)
	}

	for _, args := range []map[string]any{{paramInterval: "0s"}, {paramStorm: 0}, {paramReflected: mostRate + 1}} {
		_, err = audit.loops(args)
		if !errors.Is(err, action.ErrArguments) {
			t.Errorf("loop-audit %v error = %v; want ErrArguments", args, err)
		}
	}
}

// A switch overloaded by a storm may answer the first reading and not the second: the run must not pass for
// one that saw nothing, or the monitor would resolve the storm.
func TestLoopAuditCountsASwitchLostBetweenReadingsAsUnanswered(t *testing.T) {
	t.Parallel()

	audit, agent := newLoopAudit(t)
	audit.between = func() { agent.Variables = nil }

	report := audit.loopReport()
	if !slices.Equal(report.Unanswered, []string{"sw-a", resolveSwitchB}) ||
		!slices.ContainsFunc(report.Notes, func(note string) bool {
			return strings.HasPrefix(note, "no answer from sw-a to the second reading")
		}) {
		t.Fatalf("unanswered %q, notes %q", report.Unanswered, report.Notes)
	}
}

// A switch nobody configured advertises itself by LLDP on gi1; sw-b, behind gi24, is a switch of the
// configuration, a phone on gi2 serves the computer behind it, and an access point hangs from gi3, a shared
// port.
func TestLoopAuditFindsABridgeOnAnAccessPort(t *testing.T) {
	t.Parallel()

	for _, ids := range [][3]string{
		{"0x00005e0053b0", "0x00005e0053b0", "0x00005e0053c1"},
		{`"00:00:5E:00:53:B0"`, "0x00005e0053b0", `"00-00-5E-00-53-C1"`},
		{"0x00005e0053b0", `"00-00-5e-00-53-b0"`, "0x00005e0053c1"},
	} {
		checkBridgeOnAccessPort(t, ids[0], ids[1], ids[2])
	}
}

func checkBridgeOnAccessPort(t *testing.T, remote, local, unknown string) {
	t.Helper()

	audit := newAudit(t, strings.Replace(loopConfig, "global:\n",
		"global:\n  lan:\n    shared_ports: [{switch: sw-a, port: gi3}]\n", 1))
	values := loopValuesA()
	values[lldpRemChassisID+".0.24.1"], values[lldpRemEntry+".12.0.24.1"] = remote, "0x28"

	for port, neighbor := range map[string][3]string{
		"1": {"rogue-sw", unknown, "0x20"},
		"2": {"phone-7", "0x00005e0053c2", "0x24"},
		"3": {"ap-hall", "0x00005e0053c3", "0x30"},
	} {
		index := ".0." + port + ".1"
		values[lldpRemSysName+index], values[lldpRemPortID+index] = `"`+neighbor[0]+`"`, `"port 1"`
		values[lldpRemChassisID+index], values[lldpRemEntry+".12"+index] = neighbor[1], neighbor[2]
	}

	agent := snmpfake.With(values)
	audit.agents = map[string]*snmpfake.Agent{
		testSwitchAddress: agent,
		testSwitchBAddress: snmpfake.With(map[string]string{
			sysUpTime: "1000", dot1dBasePortIfIndex + ".1": "1", ifName + ".1": firstPortName,
			dot1qTpFdbPort + ".1.0.0.94.0.83.1": "1", lldpLocChassisID: local,
		}),
	}
	audit.between = func() { agent.Set(sysUpTime, "2000") }

	output, err := audit.loops(map[string]any{paramStrict: true})
	if !errors.Is(err, action.ErrFindings) ||
		!strings.Contains(output, "alert     lldp-bridge  -   00:00:5e:00:53:c1  -         -          sw-a gi1") ||
		!strings.Contains(output, "rogue-sw port 1 advertises itself by LLDP as bridge, on a port") ||
		!strings.Contains(output, "1 alerts, 0 warnings") {
		t.Fatalf("loop-audit with chassis %s and %s = %v\n%s", remote, local, err, output)
	}
}

// gi3 takes 300 multicasts a second, as a device flooding mDNS or SSDP sends, far below a broadcast storm.
func TestLoopAuditFindsAMulticastStorm(t *testing.T) {
	t.Parallel()

	for threshold, want := range map[int]string{0: "1 alerts, 0 warnings", 400: "no finding"} {
		audit, agent := newLoopAudit(t)
		audit.between = func() {
			agent.Set(sysUpTime, "2000")
			agent.Set(ifHCInMulticastPkts+".3", "4000")
		}

		args := map[string]any{}
		if threshold > 0 {
			args[paramMulticast] = threshold
		}

		output, err := audit.loops(args)
		if err != nil || !strings.Contains(output, want) || threshold == 0 && (!strings.Contains(output,
			"alert     multicast-storm  -   -    -         -          sw-a gi3") ||
			!strings.Contains(output, "300.0 multicasts/s in, 0.0 out, such as mDNS, SSDP or IGMP")) {
			t.Errorf("multicast %d = %v\n%s", threshold, err, output)
		}
	}
}

// A switch of the configuration that does not answer is still an LLDP neighbor of the others.
func TestLoopAuditTellsABridgeMayBeASwitchNotRead(t *testing.T) {
	t.Parallel()

	audit := newAudit(t, loopConfig)
	values := loopValuesA()
	values[lldpRemChassisID+".0.24.1"], values[lldpRemEntry+".12.0.24.1"] = "0x00005e0053b0", "0x28"
	agent := snmpfake.With(values)
	audit.agents = map[string]*snmpfake.Agent{testSwitchAddress: agent}
	audit.between = func() { agent.Set(sysUpTime, "2000") }

	output, err := audit.loops(map[string]any{paramStrict: true})
	if !errors.Is(err, action.ErrFindings) || !strings.Contains(output, "it may be sw-b, not read") {
		t.Fatalf("loop-audit without sw-b = %v\n%s", err, output)
	}
}

// A client learns nothing of a switch it may not read: loop-audit neither asks it nor names it as the one a
// bridge may be or as the root of the spanning tree.
func TestLoopAuditDoesNotNameASwitchTheCallerMayNotRead(t *testing.T) {
	t.Parallel()

	audit := newAudit(t, strings.NewReplacer("global:\n", "global:\n  mcp: {access: read}\n"+
		"  lan: {stp_root: sw-b, stp_instance_roots: {2: sw-b}}\n",
		"address: 192.0.2.25\n", "address: 192.0.2.25\n    mcp: {access: none}\n").Replace(loopConfig))
	values := loopValuesA()
	values[lldpRemSysName+".0.24.1"] = `"bridge"`
	values[lldpRemChassisID+".0.24.1"], values[lldpRemEntry+".12.0.24.1"] = "0x00005e0053b0", "0x28"
	values[stpDesignatedRoot], values[mstpRootColumn+".1.2"] = rootID, rootID
	agent := snmpfake.With(values)
	audit.agents = map[string]*snmpfake.Agent{testSwitchAddress: agent}
	audit.between = func() { agent.Set(sysUpTime, "2000") }

	output, err := invoke(t, nil, audit.functions().specs(), &action.Invocation{
		Config: audit.cfg, Out: nil, Progress: nil, Access: audit.cfg.Access, Args: action.NewArgs(), Device: "",
		Function: "loop-audit", Limit: config.LevelRead,
	})
	if err != nil || !strings.Contains(output, "bridge gi1 advertises itself") || strings.Contains(output, "sw-b") ||
		!strings.Contains(output, "the root of MSTP instance 2 is not checked") {
		t.Fatalf("loop-audit without access to sw-b = %v\n%s", err, output)
	}
}

// aggregatedSwitch is a switch whose port-channel 1 leads to the switch name, which LLDP tells on its members.
func aggregatedSwitch(name string) map[string]string {
	values := aggregationValues(map[string]string{
		ifStackStatus + ".32769.27": "1", ifStackStatus + ".32769.28": "1",
	}, false)

	for _, port := range []string{"27", "28"} {
		values[lldpRemSysName+".0."+port+".1"] = `"` + name + `"`
		values[lldpRemPortDesc+".0."+port+".1"] = `"gi` + port + `"`
	}

	return values
}

func TestLoopAuditTakesAnAggregationTowardASwitchForAnUplink(t *testing.T) {
	t.Parallel()

	agent := snmpfake.With(aggregatedSwitch(resolveSwitchB))
	audit := newAudit(t, loopConfig)
	audit.agents = map[string]*snmpfake.Agent{testSwitchAddress: agent}
	audit.between = func() {
		agent.Set(sysUpTime, "2000")
		agent.Set(ifHCInBroadcastPkts+".32769", "1260")
		agent.Set(ifHCOutBroadcastPkts+".32769", "1270")
	}

	output, err := audit.loops(map[string]any{paramPorts: true, paramDevices: []string{testSwitchA}})
	if err != nil || strings.Contains(output, kindReflection) || !strings.Contains(output, "sw-b gi27, sw-b gi28") {
		t.Errorf("a balanced uplink = %v\n%s", err, output)
	}
}

// The switch behind the aggregation is not read: with a single link its port would be no access port either.
func TestARPAuditTakesAnAggregationTowardASwitchForAnUplink(t *testing.T) {
	t.Parallel()

	for _, count := range []int{6, 300} {
		values := aggregatedSwitch("core")
		for index := range count {
			values[fmt.Sprintf("%s.1.0.0.94.0.%d.%d", dot1qTpFdbPort, 84+index/200, index%200)] = "32769"
		}

		audit := newAudit(t, loopConfig)
		audit.agents = map[string]*snmpfake.Agent{testSwitchAddress: snmpfake.With(values)}
		audit.table()

		output, err := audit.run(map[string]any{paramDevices: []string{testSwitchA}})
		if err != nil || strings.Contains(output, "port-channel 1") {
			t.Errorf("%d addresses behind the uplink = %v\n%s", count, err, output)
		}
	}
}

// A switch that is read may give a chassis ID that is no MAC address.
func TestLoopAuditKnowsASwitchByAChassisIDThatIsNoMACAddress(t *testing.T) {
	t.Parallel()

	audit, agent := newLoopAudit(t)
	audit.between = func() { agent.Set(sysUpTime, "2000") }

	values := loopValuesA()
	values[lldpRemChassisID+".0.24.1"], values[lldpRemEntry+".12.0.24.1"] = `"sw-b-chassis"`, "0x28"
	agent.Variables = snmpfake.With(values).Variables
	audit.agents[testSwitchBAddress] = snmpfake.With(map[string]string{
		sysUpTime: "1000", dot1dBasePortIfIndex + ".1": "1", ifName + ".1": firstPortName,
		dot1qTpFdbPort + ".1.0.0.94.0.83.1": "1", lldpLocChassisID: `"sw-b-chassis"`,
		baseBridgeAddress: "0x00005e0053b0",
	})

	output, err := audit.loops(nil)
	if err != nil || strings.Contains(output, kindLLDPBridge) {
		t.Errorf("a neighbor that was read = %v\n%s", err, output)
	}
}

func TestLoopAuditTakesNoRestartForATopologyChange(t *testing.T) {
	t.Parallel()

	audit, agent := newLoopAudit(t)

	for index := range agent.Variables {
		if "."+agent.Variables[index].OID == stpTopChanges {
			agent.Variables[index].Type = snmpclient.TagCounter32
		}
	}

	// From 3 to 0, a counter that did not restart went around.
	audit.between = func() {
		agent.Set(sysUpTime, "10")
		agent.Set(stpTopChanges, "0")
	}

	output, err := audit.loops(map[string]any{paramDevices: []string{testSwitchA}})
	if err != nil || strings.Contains(output, "changed during the interval") {
		t.Errorf("an agent that restarted = %v\n%s", err, output)
	}
}

func TestAuditsWithNoForwardingTableDoNotClearPortProblems(t *testing.T) {
	t.Parallel()

	audit, agent := newLoopAudit(t)
	agent.Set(fdbPrinter, "0")
	agent.Set(fdbLaptop, "0")
	agent.Set(fdbOwn, "0")

	audit.agents[testSwitchBAddress] = learnedOn("2")
	audit.table()

	arp := audit.report()
	if !slices.Equal(arp.Unchecked, []string{kindHostPort, kindNewDevice, kindCrowdedPort, kindMACFlood}) {
		t.Errorf("arp-audit unchecked = %q", arp.Unchecked)
	}

	var report loopReport

	audit.read("loop-audit", map[string]any{}, &report)

	if !slices.Equal(report.Unchecked, []string{kindMACFlap, kindOwnMAC}) {
		t.Errorf("loop-audit unchecked = %q", report.Unchecked)
	}

	agent.Set(fdbPrinter, "1")

	var next loopReport

	audit.read("loop-audit", map[string]any{}, &next)

	if len(next.Unchecked) != 0 {
		t.Errorf("working forwarding table: unchecked = %q", next.Unchecked)
	}

	audit.between = func() { agent.Set(fdbPrinter, "0") }

	var firstOnly loopReport

	audit.read("loop-audit", map[string]any{}, &firstOnly)

	if !slices.Equal(firstOnly.Unchecked, []string{kindMACFlap}) {
		t.Errorf("empty second table: unchecked = %q", firstOnly.Unchecked)
	}
}
