package network

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/transport/snmpclient"
	"github.com/inode64/netbrida/internal/transport/snmpclient/snmpfake"
)

// The printer must hold its address with its MAC address, and the camera, which is not there, be online.
const (
	hostsConfig = `global:
  user: admin
  lan:
    hosts:
      - {description: Office printer, ip: 192.0.2.50, mac: '00-00-5E-00-53-01'}
      - {description: Camera, ip: 192.0.2.60, mac: '00:00:5e:00:53:60', watch: [mac, ip]}
`
	testMovedAddress = "192.0.2.77"
	testCamera       = "192.0.2.60"
	stateStale       = "STALE"
	stateDelay       = "DELAY"
	stateProbe       = "PROBE"
	stateReachable   = "REACHABLE"
	stateFailed      = "FAILED"
	stateIncomplete  = "INCOMPLETE"
)

var (
	errNoIP        = errors.New("netlink unavailable")
	errUnreachable = errors.New("network is unreachable")
)

func TestArpAuditAsksTheHostsAndReportsAnotherMACAddress(t *testing.T) {
	t.Parallel()

	audit := newAudit(t, hostsConfig)
	audit.table("192.0.2.50 00:00:5e:00:53:01 eth0", "192.0.2.52 00:00:5e:00:53:03 eth0")

	output, err := audit.run(map[string]any{paramStrict: true})
	if err != nil || !slices.Equal(audit.knocked, []netip.Addr{
		netip.MustParseAddr(testPrinter), netip.MustParseAddr(testCamera),
	}) {
		t.Fatalf("hosts in place = %v, asked %v\n%s", err, audit.knocked, output)
	}

	// Another device answers for the printer's address.
	audit.clock = audit.clock.Add(5 * time.Minute)
	audit.answers = []string{"192.0.2.50 00:00:5e:00:53:09 eth0"}

	output, err = audit.run(map[string]any{paramStrict: true})
	if !errors.Is(err, action.ErrFindings) ||
		!strings.Contains(output, "alert     host-mac  192.0.2.50  00:00:5e:00:53:09  00:00:5e:00:53:01") ||
		!strings.Contains(output, "Office printer (192.0.2.50) is held by 00:00:5e:00:53:09, not by its MAC "+
			"address 00:00:5e:00:53:01") {
		t.Fatalf("another MAC address = %v\n%s", err, output)
	}

	// lan.expected lets that MAC address hold it.
	audit.cfg.Global.LAN.Expected = []config.Expected{{
		Description: "printer replaced", MACs: []string{"00:00:5e:00:53:09"}, IPs: []string{testPrinter},
	}}

	output, err = audit.run(map[string]any{paramStrict: true})
	if strings.Contains(output, kindHostMAC) {
		t.Fatalf("an expected MAC address = %v\n%s", err, output)
	}
}

func TestArpAuditReportsAHostOnAnotherAddress(t *testing.T) {
	t.Parallel()

	// The ARP table remembers the printer on another address, which is asked too.
	audit := newAudit(t, hostsConfig)
	audit.table("192.0.2.50 00:00:5e:00:53:01 eth0", "192.0.2.77 00:00:5e:00:53:01 eth0")
	audit.answers = []string{"192.0.2.77 00:00:5e:00:53:01 eth0"}

	output, err := audit.run(map[string]any{paramStrict: true})
	if !errors.Is(err, action.ErrFindings) || !slices.Contains(audit.knocked, netip.MustParseAddr(testMovedAddress)) ||
		!strings.Contains(output, "alert     host-ip  192.0.2.77  00:00:5e:00:53:01") ||
		!strings.Contains(output, "Office printer (192.0.2.50) holds 192.0.2.77 instead of its address") ||
		strings.Contains(output, kindHostOffline) {
		t.Fatalf("another address = %v, asked %v\n%s", err, audit.knocked, output)
	}

	// Holding both, the printer is where it must be: multi-ip tells the other one.
	audit.answers = []string{"192.0.2.50 00:00:5e:00:53:01 eth0", "192.0.2.77 00:00:5e:00:53:01 eth0"}

	output, err = audit.run(nil)
	if err != nil || strings.Contains(output, kindHostIP) {
		t.Fatalf("both addresses = %v\n%s", err, output)
	}
}

func TestArpAuditReportsAHostUnseenForTooLong(t *testing.T) {
	t.Parallel()

	audit := newAudit(t, hostsConfig)
	audit.table("192.0.2.50 00:00:5e:00:53:01 eth0")

	_, err := audit.run(nil)
	if err != nil {
		t.Fatal(err)
	}

	// The printer stops answering: five minutes is not too long yet, eleven are.
	audit.answers = []string{}

	for _, step := range []struct {
		after   time.Duration
		offline bool
	}{{5 * time.Minute, false}, {6 * time.Minute, true}} {
		audit.clock = audit.clock.Add(step.after)

		output, runErr := audit.run(map[string]any{paramStrict: true})
		if strings.Contains(output, "alert     host-offline  192.0.2.50  00:00:5e:00:53:01") != step.offline ||
			step.offline && !strings.Contains(output, "Office printer (192.0.2.50) has not been seen since") {
			t.Fatalf("after %s = %v\n%s", step.after, runErr, output)
		}
	}

	// The camera does not watch offline; when asking fails, nothing is offline.
	audit.knockErr = errNoIP

	output, err := audit.run(nil)
	if err != nil || strings.Contains(output, kindHostOffline) || strings.Contains(output, testCamera) ||
		!strings.Contains(output, "lan hosts: asking by ARP failed, offline hosts are not reported: "+errNoIP.Error()) {
		t.Fatalf("asking failed = %v\n%s", err, output)
	}

	var report arpReport

	audit.read("arp-audit", map[string]any{}, &report)

	if !slices.Equal(report.Unchecked, []string{kindHostMAC, kindHostIP, kindHostOffline}) {
		t.Fatalf("asking failed: unchecked = %q", report.Unchecked)
	}
}

func TestArpAuditDoesNotAskHostsBeyondItsNetworks(t *testing.T) {
	t.Parallel()

	// Without switches nothing tells whether a host on another network answers, and this host is no host to ask.
	audit := newAudit(t, "global:\n  user: admin\n  lan:\n    hosts:\n"+
		"      - {ip: 198.51.100.10, mac: '00:00:5e:00:53:10'}\n      - {ip: 192.0.2.1, mac: '00:00:5e:00:53:11'}\n")
	audit.table()

	output, err := audit.run(map[string]any{paramStrict: true})
	if err != nil || len(audit.knocked) != 0 || strings.Contains(output, kindHostOffline) {
		t.Fatalf("host beyond = %v, asked %v\n%s", err, audit.knocked, output)
	}
}

func neighborRows(states ...[2]string) []netlink.Neigh {
	rows := make([]netlink.Neigh, len(states))
	for index, pair := range states {
		rows[index].IP = net.ParseIP(pair[0])
		rows[index].State = map[string]int{
			stateIncomplete: netlink.NUD_INCOMPLETE,
			stateDelay:      netlink.NUD_DELAY, stateProbe: netlink.NUD_PROBE,
			stateStale: netlink.NUD_STALE, stateReachable: netlink.NUD_REACHABLE,
			stateFailed: netlink.NUD_FAILED,
		}[pair[1]]
	}

	return rows
}

func TestKnockWaitsUntilTheKernelHasTheAnswers(t *testing.T) {
	t.Parallel()

	clock := time.Date(2026, 1, 5, 10, 0, 0, 0, time.UTC)
	sent := []netip.Addr{}
	replies := [][]netlink.Neigh{
		neighborRows([2]string{testPrinter, stateDelay}, [2]string{testOwnAddress, stateIncomplete}),
		neighborRows([2]string{testPrinter, stateProbe}, [2]string{testOwnAddress, stateStale}),
		neighborRows([2]string{testPrinter, stateReachable}, [2]string{testCamera, stateFailed},
			[2]string{testOwnAddress, stateIncomplete}),
	}
	reads := 0
	asking := &knocker{
		send: func(_ context.Context, addr netip.Addr) error {
			sent = append(sent, addr)
			if addr.String() == testCamera {
				return errUnreachable
			}

			return nil
		},
		run: func(context.Context) ([]netlink.Neigh, error) {
			reads++

			return replies[min(reads, len(replies))-1], nil
		},
		wait: func(_ context.Context, pause time.Duration) error {
			clock = clock.Add(pause)

			return nil
		},
		now: func() time.Time { return clock },
	}
	targets := []netip.Addr{netip.MustParseAddr(testPrinter), netip.MustParseAddr(testCamera)}

	// This host's own entry is not asked, so its state makes no wait.
	err := asking.knock(t.Context(), targets)
	if err == nil || !strings.Contains(err.Error(), "ask 192.0.2.60: network is unreachable") || reads != 3 ||
		len(sent) != 2 {
		t.Fatalf("knock = %v after %d reads, sent %v", err, reads, sent)
	}

	// An answer that never comes stops the wait at knockWait.
	replies, reads = [][]netlink.Neigh{neighborRows([2]string{testPrinter, stateIncomplete})}, 0
	started := clock

	err = asking.knock(t.Context(), targets[:1])
	if err != nil || clock.Sub(started) != knockWait {
		t.Fatalf("knock without an answer = %v after %s", err, clock.Sub(started))
	}

	asking.run = func(context.Context) ([]netlink.Neigh, error) { return nil, errNoIP }

	err = asking.knock(t.Context(), targets[:1])
	if !errors.Is(err, errNoIP) {
		t.Fatalf("knock without netlink = %v", err)
	}
}

func TestArpAuditChecksHostsBeyondItsNetworksWithTheSwitches(t *testing.T) {
	t.Parallel()

	// sw-b gives one host's address to another MAC address and another host's MAC address another address;
	// sw-c does not answer, so the third host, which nobody gives, is not offline for sure.
	audit := newAudit(t, locateConfig)
	audit.cfg.Global.LAN.Hosts = []config.Host{
		{
			Description:  "",
			IP:           "198.51.100.10",
			MAC:          "00:00:5e:00:53:12",
			Switch:       "",
			Port:         "",
			Watch:        nil,
			OfflineAfter: 0,
		},
		{
			Description:  "",
			IP:           "198.51.100.20",
			MAC:          "00:00:5e:00:53:20",
			Switch:       "",
			Port:         "",
			Watch:        nil,
			OfflineAfter: 0,
		},
		{
			Description:  "",
			IP:           "198.51.100.30",
			MAC:          "00:00:5e:00:53:30",
			Switch:       "",
			Port:         "",
			Watch:        nil,
			OfflineAfter: 0,
		},
	}
	switchB := audit.agents[testSwitchBAddress]

	if switchB == nil {
		t.Fatal("locateAgents lost sw-b")
	}

	switchB.Variables = append(switchB.Variables,
		variable(ipNetToPhysicalPhysAddress+".2.1.4.198.51.100.10", snmpclient.TagHexString, "00005e005309"),
		variable(ipNetToPhysicalPhysAddress+".2.1.4.198.51.100.21", snmpclient.TagHexString, "00005e005320"))

	audit.table()

	output, err := audit.run(map[string]any{paramJSON: true})
	if err != nil {
		t.Fatal(err)
	}

	want := []string{"host-ip|00:00:5e:00:53:20", "host-mac|198.51.100.10"}
	if got := decodeReport(t, output).problems(); !slices.Equal(got, want) || len(audit.knocked) != 0 {
		t.Errorf("problems = %q, asked %v; want %q\n%s", got, audit.knocked, want, output)
	}
}

// The state of the network where a host hangs from a switch nobody asked is not known.
func TestArpAuditDoesNotTellThePortOfAHostWhoseSwitchWasNotAsked(t *testing.T) {
	t.Parallel()

	audit := newAudit(t, strings.Replace(loopConfig, "  user: admin\n", "  user: admin\n  lan:\n    hosts:\n"+
		"      - {ip: 192.0.2.51, mac: '00:00:5e:00:53:02', switch: sw-b, port: gi2}\n", 1))

	// LLDP does not tell that gi24 of sw-a leads to sw-b.
	agent := audit.agents[testSwitchAddress]
	if agent == nil {
		t.Fatal("no agent of " + testSwitchA)
	}

	agent.Variables = slices.DeleteFunc(agent.Variables, func(found snmpclient.Variable) bool {
		return strings.HasPrefix("."+found.OID, lldpRemEntry)
	})

	audit.table("192.0.2.51 00:00:5e:00:53:02 eth0")

	output, err := audit.run(map[string]any{paramDevices: []string{testSwitchA}})
	if err != nil || strings.Contains(output, kindHostPort) {
		t.Fatalf("arp-audit of the other switch = %v\n%s", err, output)
	}
}

// A host of another network is seen by the forwarding tables, also on the port of an LLDP neighbor, such as a virtual
// machine behind its server.
func TestArpAuditSeesAHostBehindANeighbor(t *testing.T) {
	t.Parallel()

	const machine = dot1qTpFdbPort + ".1.0.0.94.0.83.48"

	aggregation := aggregatedSwitch("server-1")
	aggregation[machine] = "32769"

	single := loopValuesA()
	single[machine] = "24"

	gone := loopValuesA()

	for name, values := range map[string]map[string]string{"aggregation": aggregation, "link": single, "gone": gone} {
		audit := newAudit(t, strings.Replace(loopConfig, "  user: admin\n", "  user: admin\n  lan:\n    hosts:\n"+
			"      - {ip: 198.51.100.30, mac: '00:00:5e:00:53:30'}\n", 1))
		delete(audit.cfg.Devices, resolveSwitchB)
		audit.agents = map[string]*snmpfake.Agent{testSwitchAddress: snmpfake.With(values)}
		audit.table()

		output, err := audit.run(nil)
		if err != nil || strings.Contains(output, kindHostOffline) != (name == "gone") {
			t.Errorf("%s = %v\n%s", name, err, output)
		}
	}
}

// The configuration places a host on a switch the caller may not read.
func TestArpAuditDoesNotNameThePlaceOfAHostTheCallerMayNotRead(t *testing.T) {
	t.Parallel()

	audit := newAudit(t, strings.NewReplacer("global:\n", "global:\n  mcp: {access: read}\n  lan:\n    hosts:\n"+
		"      - {ip: 192.0.2.50, mac: '00:00:5e:00:53:01', switch: sw-b, port: gi2}\n",
		"address: 192.0.2.25\n", "address: 192.0.2.25\n    mcp: {access: none}\n").Replace(loopConfig))
	audit.agents = map[string]*snmpfake.Agent{testSwitchAddress: loopSwitchA()}
	audit.table("192.0.2.50 00:00:5e:00:53:01 eth0")

	for _, asJSON := range []bool{false, true} {
		output, err := invoke(t, nil, audit.functions().specs(), &action.Invocation{
			Config: audit.cfg, Out: nil, Progress: nil, Access: audit.cfg.Access,
			Args: testArgs(map[string]any{paramJSON: asJSON}), Device: "", Function: auditName,
			Limit: config.LevelRead,
		})
		if err != nil || strings.Contains(output, resolveSwitchB) {
			t.Errorf("JSON %t = %v\n%s", asJSON, err, output)
		}
	}
}
