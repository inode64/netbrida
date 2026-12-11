package network

import (
	"errors"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/transport/arpcap/arpcaptest"
	"github.com/inode64/netbrida/internal/transport/snmpclient/snmpfake"
)

// A station that only the ARP table of this host shows, and a client of the access point of portsConfig.
const (
	testARPOnlyMAC = "00:00:5e:00:53:99"
	testARPOnlyIP  = "192.0.2.70"
	testClientMAC  = "00:00:5e:00:53:4f"
	testNewHostIP  = "192.0.2.53"
)

// learn runs arp-learn with write access and reads its JSON object.
func (a *audit) learn(args map[string]any) (learnReport, error) {
	a.t.Helper()

	args[paramJSON] = true

	output, err := invoke(a.t, nil, a.functions().specs(), &action.Invocation{
		Config: a.cfg, Out: nil, Progress: nil, Access: nil, Args: testArgs(args), Device: "",
		Function: "arp-learn", Limit: config.LevelWrite,
	})

	var report learnReport
	if err == nil {
		decode(a.t, output, &report)
	}

	return report, err
}

// stationsOf are the new stations of found, by MAC address.
func stationsOf(found []reportedFinding) map[string]reportedFinding {
	stations := map[string]reportedFinding{}

	for _, item := range found {
		if item.Kind == kindNewStation {
			stations[item.MAC] = item
		}
	}

	return stations
}

// newPortsAudit is an audit of sw-a of portsConfig, the printer in the ARP table, after its baseline.
func newPortsAudit(t *testing.T) *audit {
	t.Helper()

	audit := newAudit(t, portsConfig)
	audit.agents = map[string]*snmpfake.Agent{testSwitchAddress: accessSwitch(floodMACs)}
	audit.table("192.0.2.50 00:00:5e:00:53:01 eth0")
	audit.report()

	return audit
}

// joined has a host join the printer's port, a client the access point, another MAC address the flood and a
// station appear in the ARP table only.
func (a *audit) joined() {
	a.agents[testSwitchAddress] = accessSwitch(floodMACs, fdbEntry(newHostMAC, 1), fdbEntry(testClientMAC, 4),
		fdbEntry("02:00:00:00:ff:ff", floodedPort))
	a.table("192.0.2.50 00:00:5e:00:53:01 eth0", testNewHostIP+" "+newHostMAC+" eth0",
		testARPOnlyIP+" "+testARPOnlyMAC+" eth0")
}

// learnedAndJoined is newPortsAudit after arp-learn without a learning time, ten minutes later, when stations
// joined.
func learnedAndJoined(t *testing.T) *audit {
	t.Helper()

	audit := newPortsAudit(t)

	// Without an inventory no station is new.
	if found := stationsOf(audit.report().Findings); len(found) != 0 {
		t.Fatalf("new stations before arp-learn = %v", found)
	}

	// The printer, six hosts of the small switch and six clients of the access point, but not the flood, nor
	// this host and its guests behind the uplink.
	learned, err := audit.learn(map[string]any{paramDuration: "0s"})
	if err != nil || learned.Learned != 13 || learned.Inventory != 13 || learned.Added != 13 {
		t.Fatalf("arp-learn = %+v, %v", learned, err)
	}

	audit.clock = audit.clock.Add(10 * time.Minute)
	audit.joined()

	return audit
}

func TestArpLearnBuildsTheInventoryArpAuditChecksStationsAgainst(t *testing.T) {
	t.Parallel()

	audit := learnedAndJoined(t)
	report := audit.report()
	stations := stationsOf(report.Findings)
	host, client, local := stations[newHostMAC], stations[testClientMAC], stations[testARPOnlyMAC]

	if len(stations) != 3 || host.IP != testNewHostIP || host.Where != testPrinterAt ||
		host.Interface != testInterface || host.Problem != "new-station|"+newHostMAC ||
		host.Detail != "not in the inventory of arp-learn; maker unknown" ||
		client.Where != "sw-a gi4" || local.IP != testARPOnlyIP || local.Where != "" {
		t.Fatalf("new stations = %+v", stations)
	}

	if slices.ContainsFunc(report.Findings, func(item reportedFinding) bool { return item.Kind == kindNewDevice }) {
		t.Fatalf("new-device besides new-station: %q", problemsOf(report.Findings))
	}
}

func TestNewStationsCanBeAcceptedListedAndForgotten(t *testing.T) {
	t.Parallel()

	audit := learnedAndJoined(t)

	// Accepting the host, and listing the address of the other in global.lan.known, leaves the client.
	_, err := audit.learn(map[string]any{paramMACs: []string{"00-00-5E-00-53-30"}})
	if err != nil {
		t.Fatal(err)
	}

	audit.cfg.Global.LAN.Known = []string{testARPOnlyIP}

	if stations := stationsOf(audit.report().Findings); len(stations) != 1 || stations[testClientMAC].MAC == "" {
		t.Fatalf("after accepting = %+v", stations)
	}

	listed, err := audit.learn(map[string]any{paramList: true})
	if err != nil || listed.Inventory != 16 || !slices.ContainsFunc(listed.Stations, func(item knownStation) bool {
		return item.MAC == newHostMAC && item.Learned && item.Where == testPrinterAt
	}) {
		t.Fatalf("list = %+v, %v", listed, err)
	}

	// A new station stays reported for recent, an hour by default; forgetting turns new-station off.
	audit.clock = audit.clock.Add(time.Hour + time.Minute)

	if stations := stationsOf(audit.report().Findings); len(stations) != 0 {
		t.Fatalf("an hour later = %+v", stations)
	}

	forgot, err := audit.learn(map[string]any{paramForget: true})
	if err != nil || forgot.Inventory != 0 {
		t.Fatalf("forget = %+v, %v", forgot, err)
	}

	audit.table("192.0.2.50 00:00:5e:00:53:01 eth0", "192.0.2.80 00:00:5e:00:53:98 eth0")

	if stations := stationsOf(audit.report().Findings); len(stations) != 0 {
		t.Fatalf("after forget = %+v", stations)
	}
}

func TestArpLearnHasTheAuditsLearnForAWhile(t *testing.T) {
	t.Parallel()

	audit := newPortsAudit(t)

	learned, err := audit.learn(map[string]any{})
	if err != nil || !learned.LearnUntil.Equal(audit.clock.Add(defaultLearn)) {
		t.Fatalf("arp-learn = %+v, %v", learned, err)
	}

	// Within the day the audits learn what joins, and say so.
	audit.clock = audit.clock.Add(time.Hour)
	audit.joined()

	var report arpReport

	audit.read("arp-audit", map[string]any{}, &report)

	learning := func(note string) bool { return strings.HasPrefix(note, "learning stations") }
	if len(stationsOf(report.Findings)) != 0 || !slices.ContainsFunc(report.Notes, learning) {
		t.Fatalf("while learning = %q; notes %q", problemsOf(report.Findings), report.Notes)
	}

	// After it, a station the capture hears is new, and arp-audit reports it from the inventory.
	audit.clock = audit.clock.Add(defaultLearn)
	audit.played[testInterface] = []played{
		audit.at(0, arpcaptest.Request("00:00:5e:00:53:97", "192.0.2.81", testOwnAddress)),
	}

	if stations := stationsOf(audit.auditFindings("arp-watch")); len(stations) != 1 ||
		stations["00:00:5e:00:53:97"].IP != "192.0.2.81" {
		t.Fatalf("capture after learning = %+v", stations)
	}

	if stations := stationsOf(audit.report().Findings); len(stations) != 1 ||
		stations["00:00:5e:00:53:97"].Problem != "new-station|00:00:5e:00:53:97" {
		t.Fatalf("arp-audit after learning = %+v", stations)
	}
}

func TestArpLearnRefusesMixedArgumentsAndNeedsWriteAccess(t *testing.T) {
	t.Parallel()

	audit := newPortsAudit(t)

	for _, args := range []map[string]any{
		{paramMACs: []string{testPrinterMAC}},
		{paramMACs: []string{"00:00:5e"}},
		{paramList: true, paramForget: true},
		{paramList: true, paramDuration: "1h"},
		{paramDuration: "800h"},
	} {
		_, err := audit.learn(args)
		if !errors.Is(err, action.ErrArguments) {
			t.Errorf("arp-learn %v = %v; want ErrArguments", args, err)
		}
	}

	learn := slices.IndexFunc(audit.functions().specs(), func(item *action.Spec) bool {
		return item.Name == "arp-learn"
	})
	if learn < 0 {
		t.Fatal("no arp-learn")
	}

	spec := audit.functions().specs()[learn]
	if spec.Needs(testArgs(map[string]any{paramList: true})) != config.LevelRead ||
		spec.Needs(testArgs(map[string]any{})) != config.LevelWrite ||
		spec.Needs(testArgs(map[string]any{paramForget: true})) != config.LevelWrite {
		t.Error("arp-learn must need write access but to list")
	}

	_, err := audit.function("arp-learn", map[string]any{})
	if err == nil {
		t.Error("arp-learn with read access learned")
	}
}

func TestArpLearnListsTheInventoryWithReadAccess(t *testing.T) {
	t.Parallel()

	audit := newPortsAudit(t)

	output, err := audit.listUnchanged()
	if err != nil || !strings.Contains(output, "the inventory is empty") {
		t.Fatalf("list without an inventory = %q, %v", output, err)
	}

	_, err = audit.learn(map[string]any{paramDuration: "0s"})
	if err != nil {
		t.Fatal(err)
	}

	output, err = audit.listUnchanged()
	if err != nil || !strings.Contains(output, "LEARNED") ||
		!regexp.MustCompile(testPrinterMAC+`\s+192\.0\.2\.50\s+eth0\s+sw-a gi1\s.*true`).MatchString(output) {
		t.Fatalf("list = %q, %v", output, err)
	}
}

// listUnchanged runs arp-learn with list, which reads the state and never writes it back.
func (a *audit) listUnchanged() (string, error) {
	a.t.Helper()

	path := filepath.Join(a.cfg.Global.State, stateFile)

	before, err := os.Stat(path)
	if err != nil {
		a.t.Fatal(err)
	}

	output, err := a.function("arp-learn", map[string]any{paramList: true})

	after, statErr := os.Stat(path)
	if statErr != nil || !os.SameFile(before, after) {
		a.t.Fatalf("arp-learn with list wrote the state: %v", statErr)
	}

	return output, err
}

// arp-watch hears a station's IPv6 neighbor discovery too, after its ARP in the batch: the inventory keeps the
// IPv4 address, which global.lan.known and the reports go by.
func TestTheInventoryKeepsTheIPv4AddressOfAStation(t *testing.T) {
	t.Parallel()

	now := time.Date(2026, 1, 5, 10, 0, 0, 0, time.UTC)
	guest := "192.0.2.80"

	var lan config.LAN

	lan.Known = []string{"192.0.2.64/26"}
	scope := testScope()

	known, err := knownByConfig(&lan, scope)
	if err != nil {
		t.Fatal(err)
	}

	scope.known = known
	state := emptyState()
	state.KnownSince = now.Add(-time.Hour)

	for _, batch := range [][]observation{
		{seen(guest, testClientMAC), seen("fe80::5", testClientMAC), seen("2001:db8::5", testClientMAC)},
		{seen("2001:db8::5", testClientMAC)},
	} {
		state.see(state.sightings(batch, nil, &lan), now, false)
		now = now.Add(time.Minute)

		if found := state.newStations(now, scope); len(found) != 0 || state.Known[0].IP != guest {
			t.Fatalf("new stations = %+v; inventory = %+v", found, state.Known)
		}
	}
}
