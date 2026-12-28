package network

import (
	"context"
	"errors"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/transport/snmpclient"
	"github.com/inode64/netbrida/internal/transport/snmpclient/snmpfake"
)

var errCut = errors.New("request timeout")

// cutWalk is an agent whose walk of root stops after some rows.
type cutWalk struct {
	snmpclient.Agent

	root string
	rows int
}

func (c cutWalk) Walk(ctx context.Context, root string, bulk bool, each func(snmpclient.Variable) error) error {
	if root != c.root {
		return c.Agent.Walk(ctx, root, bulk, each)
	}

	left := c.rows

	err := c.Agent.Walk(ctx, root, bulk, func(variable snmpclient.Variable) error {
		if left == 0 {
			return errCut
		}

		left--

		return each(variable)
	})
	if err == nil {
		err = errCut
	}

	return err
}

// smallAgent refuses a GET of more than most OIDs.
type smallAgent struct {
	snmpclient.Agent

	most int
}

func (s smallAgent) Get(ctx context.Context, oids ...string) ([]snmpclient.Variable, error) {
	if len(oids) > s.most {
		return nil, errCut
	}

	return s.Agent.Get(ctx, oids...)
}

// withoutLLDP is the audit where the walk of the LLDP neighbors of sw-a stops at once.
func (a *audit) withoutLLDP(function string, args map[string]any) (string, error) {
	a.t.Helper()

	tested := a.functions()
	tested.connect = func(host string, options *snmpclient.Options) snmpclient.Agent {
		agent := a.agent(host, options)
		if host == testSwitchAddress {
			return cutWalk{Agent: agent, root: lldpRemEntry, rows: 0}
		}

		return agent
	}

	return invoke(a.t, nil, tested.specs(), &action.Invocation{
		Config: a.cfg, Out: nil, Progress: nil, Access: nil, Args: testArgs(args), Device: "", Function: function,
		Limit: config.LevelRead,
	})
}

// While the neighbors of a switch are not read, any of its ports may lead to another switch.
func TestLocateTellsWhenLLDPWasNotRead(t *testing.T) {
	t.Parallel()

	audit := newAudit(t, locateConfig)
	audit.agents = locateAgents()
	audit.table()

	output, err := audit.withoutLLDP("locate", map[string]any{
		paramMAC: resolveMAC, paramDevices: []string{testSwitchA},
	})
	if err != nil || strings.Contains(output, "none by LLDP") ||
		!strings.Contains(output, "sw-a: not read, so a port above may lead to another switch: LLDP neighbors:") {
		t.Fatalf("locate = %v\n%s", err, output)
	}

	output, err = audit.withoutLLDP("arp-audit", map[string]any{paramDevices: []string{testSwitchA}, paramJSON: true})

	report := decodeReport(t, output)
	if err != nil || !slices.Equal(report.Unanswered, []string{testSwitchA}) ||
		!strings.Contains(output, `"sw-a: LLDP neighbors: `) {
		t.Fatalf("arp-audit = %v\n%s", err, output)
	}
}

// gi24 sends back the broadcasts it gets, as the link to another switch does and a loop too.
func TestLoopAuditLooksForNoReflectionWithoutLLDP(t *testing.T) {
	t.Parallel()

	audit, agent := newLoopAudit(t)
	audit.between = func() {
		agent.Set(sysUpTime, "2000")
		agent.Set(ifHCInBroadcastPkts+".24", "1500")
		agent.Set(ifHCOutBroadcastPkts+".24", "1500")
	}

	output, err := audit.withoutLLDP("loop-audit", map[string]any{paramJSON: true})

	report := decodeReport(t, output)
	if err != nil || len(report.Findings) != 0 || !slices.Contains(report.Unanswered, testSwitchA) {
		t.Fatalf("loop-audit = %v\n%s", err, output)
	}
}

// An agent that stops in the middle of its ARP table told what it gave before, and may have the older table.
func TestARPMACKeepsWhatTheWalkGave(t *testing.T) {
	t.Parallel()

	for name, table := range map[string]string{
		"before it stopped":  ipNetToPhysicalPhysAddress + ".2.1.4.192.0.2.51",
		"in the older table": ipNetToMediaPhysAddress + ".2.192.0.2.51",
	} {
		agent := cutWalk{
			Agent: snmpfake.With(map[string]string{table: "0x00005e005302"}), root: ipNetToPhysicalPhysAddress, rows: 1,
		}

		mac, err := arpMAC(t.Context(), agent, netip.MustParseAddr("192.0.2.51"))
		if err != nil || mac != resolveMAC {
			t.Errorf("%s: arpMAC = %q, %v; want %s", name, mac, err, resolveMAC)
		}
	}
}

// An agent that refuses a request that long must not hide the ports that are down.
func TestFleetTellsThePortsItCouldNotRead(t *testing.T) {
	t.Parallel()

	values := map[string]string{}

	for port := 1; port <= getChunk/2; port++ {
		index := "." + strconv.Itoa(port)
		values[ifType+index], values[ifAdminStatus+index], values[ifOperStatus+index] = "6", "1", "2"
		values[ifName+index], values[ifAlias+index] = `"gi`+index[1:]+`"`, `"server"`
	}

	agent := snmpfake.With(values)

	text, down, _ := ports(t.Context(), agent)
	if down != getChunk/2 || strings.Contains(text, "not read") {
		t.Fatalf("ports = %q, %d", text, down)
	}

	text, down, _ = ports(t.Context(), smallAgent{Agent: agent, most: getChunk / 2})
	if down != getChunk/2 || text != "ports 0/10 up; the descriptions of 10 more ports down were not read" {
		t.Fatalf("ports not read = %q, %d", text, down)
	}
}

// deafAgent is an agent that, while on tells so, does not answer the walks of root nor the GETs of an object that
// ends in part.
type deafAgent struct {
	snmpclient.Agent

	on         func() bool
	root, part string
}

func (d deafAgent) Get(ctx context.Context, oids ...string) ([]snmpclient.Variable, error) {
	if d.on() && d.part != "" && slices.ContainsFunc(oids, func(oid string) bool {
		return strings.HasSuffix(oid, d.part)
	}) {
		return nil, errCut
	}

	return d.Agent.Get(ctx, oids...)
}

func (d deafAgent) Walk(ctx context.Context, root string, bulk bool, each func(snmpclient.Variable) error) error {
	if d.on() && root == d.root {
		return errCut
	}

	return d.Agent.Walk(ctx, root, bulk, each)
}

// deaf runs function on sw-a, whose agent does not answer walks of root nor GETs that end in part, and reads its
// report into report.
func (a *audit) deaf(function string, on func() bool, root, part string, report any) {
	a.t.Helper()

	tested := a.functions()
	tested.connect = func(host string, options *snmpclient.Options) snmpclient.Agent {
		return deafAgent{Agent: a.agent(host, options), on: on, root: root, part: part}
	}

	output, err := invoke(a.t, nil, tested.specs(), &action.Invocation{
		Config: a.cfg, Out: nil, Progress: nil, Access: nil,
		Args: testArgs(map[string]any{paramJSON: true, paramDevices: []string{testSwitchA}}), Device: "",
		Function: function, Limit: config.LevelRead,
	})
	if err != nil {
		a.t.Fatalf("%s = %v\n%s", function, err, output)
	}

	decode(a.t, output, report)
}

// A switch that answers the uptime and not a table does not tell the problems of that table: the run must not pass
// for one that saw none, or the monitor would resolve them.
func TestLoopAuditCountsAPartialReadingAsUnanswered(t *testing.T) {
	t.Parallel()

	for _, test := range []struct{ root, part, note string }{
		{root: ifOperStatus, part: "", note: "no IEEE8021-MSTP-MIB"},
		{root: stpPortState, part: "", note: "no spanning tree by SNMP"},
		{root: mstpDesignatedRoot, part: "", note: "no IEEE8021-MSTP-MIB"},
		{root: "", part: ifHCInBroadcastPkts + ".24", note: ""},
		{root: "", part: ifHCOutMulticastPkts + ".24", note: ""},
		{root: dot1qTpFdbPort, part: "", note: "no forwarding table by SNMP"},
	} {
		for _, second := range []bool{false, true} {
			// Without its forwarding table the first reading is no answer at all.
			if test.root == dot1qTpFdbPort && !second {
				continue
			}

			audit, agent := newLoopAudit(t)
			reading := false
			audit.between = func() {
				reading = true

				agent.Set(sysUpTime, "2000")
			}

			var report loopReport

			audit.deaf("loop-audit", func() bool { return reading == second }, test.root, test.part, &report)

			// The second reading walks only the forwarding table.
			lost := !second || test.part != "" || test.root == dot1qTpFdbPort
			if slices.Contains(report.Unanswered, testSwitchA) != lost {
				t.Errorf("%s%s, second reading %t: unanswered %q, notes %q", test.root, test.part, second,
					report.Unanswered, report.Notes)
			}

			if test.note != "" && test.root != ifOperStatus && lost &&
				strings.Contains(strings.Join(report.Notes, "\n"), test.note) {
				t.Errorf("%s, second reading %t: a false note in %q", test.root, second, report.Notes)
			}
		}
	}
}

// The ARP table of a switch gives the address of this host another MAC address, until it is not read.
func TestARPAuditCountsAnARPTableNotReadAsUnanswered(t *testing.T) {
	t.Parallel()

	for _, cut := range []bool{false, true} {
		values := loopValuesA()
		values[ipNetToMediaPhysAddress+".2.192.0.2.1"] = "0x00005e0053ee"
		audit := newAudit(t, loopConfig)
		audit.agents = map[string]*snmpfake.Agent{testSwitchAddress: snmpfake.With(values)}
		audit.table()

		var report arpReport

		audit.deaf("arp-audit", func() bool { return cut }, ipNetToMediaPhysAddress, "", &report)

		if claimed := len(report.Findings) == 1 && report.Findings[0].Kind == kindGateway; claimed == cut ||
			slices.Contains(report.Unanswered, testSwitchA) != cut {
			t.Errorf(
				"table not read %t: findings %q, unanswered %q",
				cut,
				problemsOf(report.Findings),
				report.Unanswered,
			)
		}
	}
}

func always() bool { return true }

// deafTo runs function where the agent of sw-a does not answer walks of root.
func (a *audit) deafTo(root, function string, args map[string]any) (string, error) {
	a.t.Helper()

	tested := a.functions()
	tested.connect = func(host string, options *snmpclient.Options) snmpclient.Agent {
		on := func() bool { return host == testSwitchAddress }

		return deafAgent{Agent: a.agent(host, options), on: on, root: root, part: ""}
	}

	return invoke(a.t, nil, tested.specs(), &action.Invocation{
		Config: a.cfg, Out: nil, Progress: nil, Access: nil, Args: testArgs(args), Device: "", Function: function,
		Limit: config.LevelRead,
	})
}

// Without the names the switch has, its ports seem to be others than those the configuration names.
func TestASwitchThatDoesNotTellItsNamesIsNotRead(t *testing.T) {
	t.Parallel()

	audit := newAudit(t, strings.Replace(loopConfig, "  user: admin\n", "  user: admin\n  lan:\n    hosts:\n"+
		"      - {ip: 192.0.2.50, mac: '00:00:5e:00:53:01', switch: sw-a, port: gi1}\n", 1))
	audit.agents = map[string]*snmpfake.Agent{testSwitchAddress: loopSwitchA()}
	audit.table("192.0.2.50 00:00:5e:00:53:01 eth0")

	var report arpReport

	audit.deaf("arp-audit", always, ifName, "", &report)

	if len(report.Findings) != 0 || !slices.Equal(report.Unanswered, []string{testSwitchA}) {
		t.Fatalf("findings %q, unanswered %q", problemsOf(report.Findings), report.Unanswered)
	}
}

// What the forwarding table of the switch tells does not wait for its ARP table, nor for the members of its
// aggregations when no neighbor hides behind one.
func TestATableNotReadDoesNotHideWhatTheOthersTell(t *testing.T) {
	t.Parallel()

	for _, root := range []string{ipNetToPhysicalPhysAddress, ipNetToMediaPhysAddress, tplinkPortLAG} {
		audit := newAudit(t, portsConfig)
		audit.agents = map[string]*snmpfake.Agent{testSwitchAddress: accessSwitch(floodMACs)}
		audit.table("192.0.2.50 00:00:5e:00:53:01 eth0")

		var report arpReport

		audit.deaf("arp-audit", always, root, "", &report)

		lost := root != tplinkPortLAG
		if !slices.Contains(problemsOf(report.Findings), "alert mac-flood|sw-a gi3") ||
			slices.Contains(report.Unanswered, testSwitchA) != lost {
			t.Errorf("%s: findings %q, unanswered %q, notes %q", root, problemsOf(report.Findings), report.Unanswered,
				report.Notes)
		}
	}
}

// The newer ARP table stops after a row; the older one is whole.
func TestARPEntriesTakesTheTableThatIsWhole(t *testing.T) {
	t.Parallel()

	agent := cutWalk{Agent: snmpfake.With(map[string]string{
		ipNetToPhysicalPhysAddress + ".2.1.4.192.0.2.51": "0x00005e005302",
		ipNetToPhysicalPhysAddress + ".2.1.4.192.0.2.52": "0x00005e005303",
		ipNetToMediaPhysAddress + ".2.192.0.2.51":        "0x00005e005302",
		ipNetToMediaPhysAddress + ".2.192.0.2.52":        "0x00005e005303",
	}), root: ipNetToPhysicalPhysAddress, rows: 1}

	entries, err := arpEntries(t.Context(), agent)
	if err != nil || len(entries) != 2 {
		t.Fatalf("arpEntries = %v, %v; want both rows", entries, err)
	}
}

// The neighbors were read, and none is on an aggregation the switch did not tell the members of.
func TestLocateTellsTheNeighborsWithoutTheAggregations(t *testing.T) {
	t.Parallel()

	audit := newAudit(t, locateConfig)
	audit.agents = locateAgents()
	audit.table()

	args := map[string]any{paramMAC: resolveMAC, paramDevices: []string{testSwitchA}}

	whole, err := audit.deafTo("", "locate", args)
	if err != nil {
		t.Fatal(err)
	}

	output, err := audit.deafTo(ifStackStatus, "locate", args)
	if err != nil || output != whole || !strings.Contains(output, "sw-b") {
		t.Fatalf("locate without the aggregations = %v\n%s\nwant\n%s", err, output, whole)
	}
}

// The switches hold no such address, or did not tell it: they are not the same.
func TestLocateTellsTheARPTablesItCouldNotRead(t *testing.T) {
	t.Parallel()

	audit := newAudit(t, locateConfig)
	audit.agents = locateAgents()
	audit.table()

	output, err := audit.deafTo(ipNetToMediaPhysAddress, "locate", map[string]any{paramIP: testMovedAddress})
	if !strings.Contains(output, "sw-a: its ARP table was not read whole") {
		t.Fatalf("locate = %v\n%s", err, output)
	}
}

// A device that answers its uptime and not its ports or alarms is no healthy device.
func TestFleetTellsWhatItCouldNotRead(t *testing.T) {
	t.Parallel()

	switchAgent := snmpfake.With(map[string]string{
		ifType + ".1": "6", ifAdminStatus + ".1": "1", ifOperStatus + ".1": "2", ifName + ".1": firstPortName,
		ifAlias + ".1": `"server"`,
	})

	for _, root := range []string{ifType, ifAdminStatus, ifOperStatus} {
		text, down, unread := ports(t.Context(), deafAgent{Agent: switchAgent, on: always, root: root, part: ""})
		if !unread || down != 0 || !strings.HasPrefix(text, "ports not read: ") {
			t.Errorf("ports without %s = %q, %d, %t", root, text, down, unread)
		}
	}

	card := snmpfake.With(map[string]string{apcBattery: "3", apcReplace: "2", apcOutput: "2", upsAlarmsPresent: "0"})

	text, alarm, unread := upsAlarm(t.Context(), card)
	if !alarm || unread {
		t.Errorf("a UPS with an alarm = %q, %t, %t", text, alarm, unread)
	}

	part := strings.TrimPrefix(apcReplace, ".1.3.6.1.4.1")

	text, alarm, unread = upsAlarm(t.Context(), deafAgent{Agent: card, on: always, root: "", part: part})
	if alarm || !unread || !strings.HasPrefix(text, "UPS alarms not read: ") {
		t.Errorf("a UPS whose card did not answer = %q, %t, %t", text, alarm, unread)
	}
}

// refusedCounters is an agent without the counters of ifXTable.
type refusedCounters struct{ snmpclient.Agent }

func (r refusedCounters) Get(ctx context.Context, oids ...string) ([]snmpclient.Variable, error) {
	if slices.ContainsFunc(oids, func(oid string) bool { return strings.HasPrefix(oid, ifHCInBroadcastPkts) }) {
		return nil, snmpclient.ErrAgent
	}

	return r.Agent.Get(ctx, oids...)
}

func TestLoopAuditTellsThatItCannotSeeStorms(t *testing.T) {
	t.Parallel()

	audit, agent := newLoopAudit(t)
	audit.between = func() { agent.Set(sysUpTime, "2000") }

	tested := audit.functions()
	tested.connect = func(host string, options *snmpclient.Options) snmpclient.Agent {
		return refusedCounters{Agent: audit.agent(host, options)}
	}

	output, err := invoke(t, nil, tested.specs(), &action.Invocation{
		Config: audit.cfg, Out: nil, Progress: nil, Access: nil,
		Args: testArgs(map[string]any{paramDevices: []string{testSwitchA}}), Device: "", Function: "loop-audit",
		Limit: config.LevelRead,
	})
	if err != nil || !strings.Contains(output, "sw-a: no broadcast and multicast counters") {
		t.Fatalf("loop-audit = %v\n%s", err, output)
	}
}
