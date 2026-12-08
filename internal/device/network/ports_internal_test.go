package network

import (
	"encoding/json"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/inode64/netbrida/internal/transport/snmpclient"
	"github.com/inode64/netbrida/internal/transport/snmpclient/snmpfake"
)

// sw-a is the only switch; port 4 is an access point and gi24 the way toward this host.
const portsConfig = `global:
  user: admin
  password: Secret123
  snmp:
    community: fixture-ro
  lan:
    uplinks: [{switch: sw-a, port: gi24}]
    shared_ports: [{switch: sw-a, port: '4'}]
devices:
  sw-a:
    address: 192.0.2.20
    type: switch
`

const (
	floodedPort = 3
	newHostMAC  = "00:00:5e:00:53:30"
	newLocalMAC = "06:00:00:00:00:01"
)

// fdbEntry is the port of the forwarding table of a switch that learned mac.
func fdbEntry(mac string, port int) snmpclient.Variable {
	arcs := []string{}

	for octet := range strings.SplitSeq(mac, ":") {
		value, _ := strconv.ParseUint(octet, 16, 8) //nolint:errcheck // Test addresses are well formed.
		arcs = append(arcs, strconv.FormatUint(value, 10))
	}

	return variable(dot1dTpFdbPort+"."+strings.Join(arcs, "."), snmpclient.TagInteger, strconv.Itoa(port))
}

// accessSwitch is sw-a: the printer on gi1, a small switch with six hosts on gi2, a flood of locally
// administered MAC addresses on gi3, an access point with six clients on gi4, another switch on gi23, known
// by LLDP, and this host and its guests behind gi24.
func accessSwitch(flood int, more ...snmpclient.Variable) *snmpfake.Agent {
	ports := []int{1, 2, floodedPort, 4, 23, 24}
	variables := make([]snmpclient.Variable, 0, 2*len(ports)+flood+len(more)+40)

	for _, port := range ports {
		variables = append(variables, variable(dot1dBasePortIfIndex+"."+strconv.Itoa(port), snmpclient.TagInteger,
			strconv.Itoa(port)))
	}

	for _, port := range ports {
		variables = append(variables, variable(ifName+"."+strconv.Itoa(port), snmpclient.TagString,
			"gi"+strconv.Itoa(port)))
	}

	variables = append(variables, fdbEntry(testPrinterMAC, 1))

	for index := range 6 {
		variables = append(variables, fdbEntry(fmt.Sprintf("00:00:5e:00:53:%02x", 0x20+index), 2),
			fdbEntry(fmt.Sprintf("00:00:5e:00:53:%02x", 0x40+index), 4))
	}

	for index := range flood {
		variables = append(variables, fdbEntry(fmt.Sprintf("02:00:00:00:%02x:%02x", index>>8, index&0xff),
			floodedPort))
	}

	for index := range 10 {
		variables = append(variables, fdbEntry(fmt.Sprintf("00:00:5e:00:53:%02x", 0x60+index), 23),
			fdbEntry(fmt.Sprintf("00:00:5e:00:53:%02x", 0x80+index), 24))
	}

	variables = append(variables, more...)
	variables = append(variables, variable(lldpRemSysName+".0.23.1", snmpclient.TagString, "sw-b"),
		variable(lldpRemPortID+".0.23.1", snmpclient.TagString, "gi1"))

	return &snmpfake.Agent{Variables: variables}
}

func (a *audit) report(args map[string]any) arpReport {
	a.t.Helper()

	output, err := a.run(args)
	if err != nil {
		a.t.Fatalf("%v\n%s", err, output)
	}

	var report arpReport

	decode(a.t, output, &report)

	return report
}

// decode reads the JSON object a run printed into value.
func decode(t *testing.T, output string, value any) {
	t.Helper()

	err := json.Unmarshal([]byte(output), value)
	if err != nil {
		t.Fatalf("%v\n%s", err, output)
	}
}

// problemsOf are the severity and the problem of each finding.
func problemsOf(found []reportedFinding) []string {
	problems := make([]string, 0, len(found))
	for _, item := range found {
		problems = append(problems, item.Severity+" "+item.Problem)
	}

	return problems
}

func TestArpAuditReportsCrowdedAndFloodedAccessPorts(t *testing.T) {
	t.Parallel()

	audit := newAudit(t, portsConfig)
	audit.agents = map[string]*snmpfake.Agent{testSwitchAddress: accessSwitch(floodMACs)}
	audit.table("192.0.2.50 00:00:5e:00:53:01 eth0")

	// The access point, the other switch and this host hold many MAC addresses, but no finding.
	report := audit.report(map[string]any{paramJSON: true})
	want := []string{"alert mac-flood|sw-a gi3", "warning crowded-port|sw-a gi2"}

	if !slices.Equal(problemsOf(report.Findings), want) ||
		report.Findings[0].Detail != "holds 256 MAC addresses, 256 random or locally administered: "+
			"02:00:00:00:00:00, 02:00:00:00:00:01, 02:00:00:00:00:02, 02:00:00:00:00:03, 02:00:00:00:00:04, "+
			"02:00:00:00:00:05, 02:00:00:00:00:06, 02:00:00:00:00:07 and 248 more" ||
		!strings.HasPrefix(report.Findings[1].Detail, "holds 6 MAC addresses: 00:00:5e:00:53:20, ") ||
		!slices.Contains(report.Notes, "switches: 269 MAC addresses on 4 access ports") ||
		!slices.Contains(report.Notes, "first run that reads the switches: baseline of 7 MAC addresses recorded") {
		t.Fatalf("problems = %q; want %q\n%+v", problemsOf(report.Findings), want, report)
	}

	// One MAC address fewer is no flood, but still crowded; and lan.max_port_macs allows the small switch.
	audit = newAudit(t, strings.Replace(portsConfig, "  lan:\n", "  lan:\n    max_port_macs: 6\n", 1))
	audit.agents = map[string]*snmpfake.Agent{testSwitchAddress: accessSwitch(floodMACs - 1)}
	audit.table()

	report = audit.report(map[string]any{paramJSON: true})
	if want = []string{"warning crowded-port|sw-a gi3"}; !slices.Equal(problemsOf(report.Findings), want) {
		t.Errorf("max_port_macs 6 = %q; want %q", problemsOf(report.Findings), want)
	}

	// Without an answer from every switch the MAC addresses behind one could hang from the port toward it.
	audit.agents[testSwitchAddress] = nil

	report = audit.report(map[string]any{paramJSON: true})
	if len(report.Findings) != 0 || !slices.Contains(report.Notes, "a switch did not answer: the MAC addresses "+
		"of each access port are not counted, since those behind it hang from the port toward it") {
		t.Errorf("unanswered = %+v", report)
	}
}

func TestArpAuditReportsNewDevicesOnAccessPorts(t *testing.T) {
	t.Parallel()

	audit := newAudit(t, portsConfig)
	audit.agents = map[string]*snmpfake.Agent{testSwitchAddress: accessSwitch(floodMACs)}
	audit.table("192.0.2.50 00:00:5e:00:53:01 eth0")

	report := audit.report(map[string]any{paramJSON: true})
	if slices.ContainsFunc(report.Findings, func(item reportedFinding) bool { return item.Kind == kindNewDevice }) {
		t.Fatalf("baseline = %q", problemsOf(report.Findings))
	}

	// Ten minutes later a host joins the printer's port, a random MAC address the small switch, a client the
	// access point and another MAC address the flood: only the first two are new devices.
	audit.clock = audit.clock.Add(10 * time.Minute)
	audit.agents[testSwitchAddress] = accessSwitch(floodMACs, fdbEntry(newHostMAC, 1), fdbEntry(newLocalMAC, 2),
		fdbEntry("00:00:5e:00:53:4f", 4), fdbEntry("02:00:00:00:ff:ff", floodedPort))
	audit.table("192.0.2.50 00:00:5e:00:53:01 eth0", "192.0.2.51 "+newHostMAC+" eth0")

	report = audit.report(map[string]any{paramJSON: true})

	devices := map[string]reportedFinding{}

	for _, item := range report.Findings {
		if item.Kind == kindNewDevice {
			devices[item.MAC] = item
		}
	}

	if len(devices) != 2 || devices[newHostMAC].Problem != "new-device|"+newHostMAC ||
		devices[newHostMAC].IP != "192.0.2.51" ||
		devices[newHostMAC].Interface != testInterface ||
		devices[newHostMAC].Where != "sw-a gi1" ||
		devices[newHostMAC].Detail != "first learned on an access port; maker unknown" ||
		devices[newLocalMAC].MAC != newLocalMAC ||
		devices[newLocalMAC].Where != "sw-a gi2" ||
		devices[newLocalMAC].Detail != "first learned on an access port; random or locally administered MAC address" {
		t.Fatalf("new devices = %+v", devices)
	}

	// They stay reported for recent, an hour by default.
	audit.clock = audit.clock.Add(time.Hour + time.Minute)

	report = audit.report(map[string]any{paramJSON: true})
	if slices.ContainsFunc(report.Findings, func(item reportedFinding) bool { return item.Kind == kindNewDevice }) {
		t.Errorf("an hour later = %q", problemsOf(report.Findings))
	}
}

func TestLearnedMACsExpireAndKeepTheNewest(t *testing.T) {
	t.Parallel()

	start := time.Date(2026, 1, 5, 10, 0, 0, 0, time.UTC)
	state := lanState{
		Updated:      start,
		DevicesSince: start,
		Pairs:        []pair{},
		Tables:       []tablePair{},
		Tallies:      []askedBy{},
		Events:       []finding{},
		OwnPorts:     []ownPort{},
		Devices:      []learnedMAC{},
		Version:      stateVersion,
	}

	for index := range mostDevices + 2 {
		at := start.Add(time.Duration(index) * time.Second)
		state.Devices = append(state.Devices, learnedMAC{
			FirstSeen: at, LastSeen: at, MAC: fmt.Sprintf("02:00:00:%02x:%02x:%02x", index>>16, index>>8&0xff,
				index&0xff), Where: "sw-a gi1",
		})
	}

	state.prune(start.Add(time.Hour))

	if len(state.Devices) != mostDevices || state.Devices[0].MAC != "02:00:00:00:00:02" {
		t.Fatalf("after the cap = %d from %s", len(state.Devices), state.Devices[0].MAC)
	}

	state.prune(start.Add(pairRetention + 24*time.Hour))

	if len(state.Devices) != 0 {
		t.Errorf("after retention = %d", len(state.Devices))
	}
}

// The baseline waits for every switch: one taken without sw-b would report every device behind it as new
// once sw-b answers.
func TestArpAuditTakesTheBaselineWhenEverySwitchAnswers(t *testing.T) {
	t.Parallel()

	audit := newAudit(t, portsConfig+"  sw-b:\n    address: 192.0.2.25\n    type: switch\n")
	audit.agents = map[string]*snmpfake.Agent{testSwitchAddress: accessSwitch(0)}
	audit.table("192.0.2.50 00:00:5e:00:53:01 eth0")

	report := audit.report(map[string]any{paramJSON: true})
	if !slices.Contains(report.Notes, "a switch did not answer: no baseline of the MAC addresses is recorded "+
		"until every switch answers") {
		t.Fatalf("without sw-b = %q", report.Notes)
	}

	audit.clock = audit.clock.Add(10 * time.Minute)
	audit.agents["192.0.2.25"] = accessSwitch(0, fdbEntry(newHostMAC, 1))

	report = audit.report(map[string]any{paramJSON: true})
	if slices.ContainsFunc(report.Findings, func(item reportedFinding) bool { return item.Kind == kindNewDevice }) ||
		!slices.ContainsFunc(report.Notes, func(note string) bool { return strings.HasPrefix(note, "first run") }) {
		t.Fatalf("with sw-b = %q\n%q", problemsOf(report.Findings), report.Notes)
	}
}
