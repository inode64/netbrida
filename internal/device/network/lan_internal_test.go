package network

import (
	"encoding/json"
	"slices"
	"testing"
	"time"

	"github.com/inode64/netbrida/internal/transport/snmpclient"
)

// Addresses of the problems of a finding: a MAC address holding two addresses, and one claiming this host's.
const (
	testSecondAddress = "192.0.2.61"
	testClaimingMAC   = "00:00:5e:00:53:ee"
	testOtherPrinter  = "00:00:5e:00:53:09"
)

// lanFinding is a finding of kind on what it names; at, severity and detail do not make the problem.
func lanFinding(kind, ip, mac, previous, iface, where string) finding {
	return finding{
		At: time.Time{}, Severity: severityAlert, Kind: kind, IP: ip, MAC: mac, Previous: previous, Interface: iface,
		Where: where, Detail: "",
	}
}

func TestProblemStaysTheSameWhileTheProblemLasts(t *testing.T) {
	t.Parallel()

	recently := lanFinding(kindTopology, "", "", "", "", testSwitchA)
	recently.Severity, recently.Detail = severityWarning, "the spanning tree changed 2m ago"

	for _, pair := range [][2]finding{
		// Which MAC address claimed first depends on the run that saw it.
		{
			lanFinding(kindConflict, testPrinter, testPrinterMAC, testOtherPrinter, "", ""),
			lanFinding(kindConflict, testPrinter, testOtherPrinter, testPrinterMAC, "", ""),
		},
		// The address a MAC address holding several is listed by follows the ARP cache.
		{
			lanFinding(kindMultiIP, "192.0.2.60", resolveMAC, "", testInterface, "sw-a gi1"),
			lanFinding(kindMultiIP, testSecondAddress, resolveMAC, "", "eth1", ""),
		},
		// A loop moves a MAC address between ports, and many MAC addresses.
		{
			lanFinding(kindMACFlap, "", resolveMAC, "", "", "sw-a gi3"),
			lanFinding(kindMACFlap, "", testPrinterMAC, "", "", "sw-a gi2"),
		},
		// The spanning tree changing now is an alert, having changed recently a warning.
		{lanFinding(kindTopology, "", "", "", "", testSwitchA), recently},
		// Any MAC address on the address of a host of lan.hosts, and any address its MAC address holds.
		{
			lanFinding(kindHostMAC, testPrinter, testOtherPrinter, testPrinterMAC, "", ""),
			lanFinding(kindHostMAC, testPrinter, testClaimingMAC, testPrinterMAC, "", "sw-a gi4"),
		},
		{
			lanFinding(kindHostIP, testSecondAddress, testPrinterMAC, "", "", ""),
			lanFinding(kindHostIP, "192.0.2.60", testPrinterMAC, "", "", ""),
		},
		// A poisoner whose MAC address the ARP table forgot, heard on another interface.
		{
			lanFinding(kindNamePoison, testPrinter, testPrinterMAC, "", testInterface, ""),
			lanFinding(kindNamePoison, testPrinter, "", "", "eth1", ""),
		},
		// A new device that moves to another port and that this host learns the address of.
		{
			lanFinding(kindNewDevice, "", testPrinterMAC, "", "", "sw-a gi1"),
			lanFinding(kindNewDevice, testPrinter, testPrinterMAC, "", testInterface, "sw-a gi2"),
		},
		// A capture and arp-audit tell the claim of an address of this host by different means.
		{
			lanFinding(kindGateway, testOwnAddress, testClaimingMAC, "", testInterface, ""),
			lanFinding(kindGateway, testOwnAddress, testClaimingMAC, "", "", "ARP table of sw-b"),
		},
	} {
		if first, second := problem(&pair[0]), problem(&pair[1]); first != second {
			t.Errorf("problem(%+v) = %q, problem(%+v) = %q; want the same", pair[0], first, pair[1], second)
		}
	}
}

func TestProblemTellsProblemsApart(t *testing.T) {
	t.Parallel()

	for _, pair := range [][2]finding{
		// An ARP storm on an interface and a broadcast storm on a switch port are different problems.
		{lanFinding(kindStorm, "", "", "", testSwitchA, ""), lanFinding(kindStorm, "", "", "", "", testSwitchA)},
		{lanFinding(kindMACFlap, "", "", "", "", "sw-a gi1"), lanFinding(kindMACFlap, "", "", "", "", "sw-b gi1")},
		{
			lanFinding(kindCrowdedPort, "", "", "", "", "sw-a gi2"),
			lanFinding(kindCrowdedPort, "", "", "", "", "sw-a gi3"),
		},
		{
			lanFinding(kindGateway, testOwnAddress, testClaimingMAC, "", "", ""),
			lanFinding(kindGateway, testOwnAddress, testPrinterMAC, "", "", ""),
		},
	} {
		if first, second := problem(&pair[0]), problem(&pair[1]); first == second {
			t.Errorf("problem(%+v) = problem(%+v) = %q; want different", pair[0], pair[1], first)
		}
	}
}

// reportJSON is what monitoring reads from the JSON of a LAN audit.
type reportJSON struct {
	Findings []struct {
		Kind    string `json:"kind"`
		Problem string `json:"problem"`
	} `json:"findings"`
	Unanswered []string `json:"unanswered"`
}

func decodeReport(t *testing.T, output string) *reportJSON {
	t.Helper()

	var report reportJSON

	err := json.Unmarshal([]byte(output), &report)
	if err != nil {
		t.Fatalf("JSON = %v\n%s", err, output)
	}

	return &report
}

func (r *reportJSON) problems() []string {
	names := make([]string, 0, len(r.Findings))
	for _, item := range r.Findings {
		names = append(names, item.Problem)
	}

	slices.Sort(names)

	return names
}

func TestArpAuditJSONTellsProblemsAndUnansweredSwitches(t *testing.T) {
	t.Parallel()

	audit := newAudit(t, locateConfig)
	switchB := audit.agents["192.0.2.25"]

	if switchB == nil {
		t.Fatal("locateAgents lost sw-b")
	}

	switchB.Variables = append(switchB.Variables,
		variable(ipNetToPhysicalPhysAddress+".2.1.4.192.0.2.1", snmpclient.TagHexString, "00005e0053ee"),
		variable(ipNetToPhysicalPhysAddress+".2.1.4.192.0.2.50", snmpclient.TagHexString, "00005e005308"))

	audit.table("192.0.2.50 00:00:5e:00:53:01 eth0", "192.0.2.60 00:00:5e:00:53:07 eth0",
		testSecondAddress+" 00:00:5e:00:53:07 eth0")

	output, err := audit.run(map[string]any{paramJSON: true})
	if err != nil {
		t.Fatal(err)
	}

	report := decodeReport(t, output)
	want := []string{
		"conflict|192.0.2.50|00:00:5e:00:53:01|00:00:5e:00:53:08",
		"gateway-claimed|192.0.2.1|" + testClaimingMAC,
		"multi-ip|00:00:5e:00:53:07",
	}

	if got := report.problems(); !slices.Equal(got, want) || !slices.Equal(report.Unanswered, []string{"sw-c"}) {
		t.Errorf("problems = %q, unanswered = %q; want %q and sw-c\n%s", got, report.Unanswered, want, output)
	}
}

func TestLoopAuditJSONTellsProblemsAndUnansweredSwitches(t *testing.T) {
	t.Parallel()

	audit, agent := newLoopAudit(t)
	audit.between = func() {
		agent.Set(sysUpTime, "2000")
		agent.Set(ifHCInBroadcastPkts+".2", "7000")
		agent.Set(fdbLaptop, "3")
	}

	output, err := audit.loops(map[string]any{paramJSON: true})
	if err != nil {
		t.Fatal(err)
	}

	report := decodeReport(t, output)
	want := []string{"mac-flap|sw-a", "storm||sw-a gi2"}

	if got := report.problems(); !slices.Equal(got, want) || !slices.Equal(report.Unanswered, []string{"sw-b"}) {
		t.Errorf("problems = %q, unanswered = %q; want %q and sw-b\n%s", got, report.Unanswered, want, output)
	}
}
