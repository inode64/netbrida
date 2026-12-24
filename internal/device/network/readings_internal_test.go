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
		if mac := arpMAC(t.Context(), agent, netip.MustParseAddr("192.0.2.51")); mac != resolveMAC {
			t.Errorf("%s: arpMAC = %q; want %s", name, mac, resolveMAC)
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

	text, down := ports(t.Context(), agent)
	if down != getChunk/2 || strings.Contains(text, "not read") {
		t.Fatalf("ports = %q, %d", text, down)
	}

	text, down = ports(t.Context(), smallAgent{Agent: agent, most: getChunk / 2})
	if down != getChunk/2 || text != "ports 0/10 up; the descriptions of 10 more ports down were not read" {
		t.Fatalf("ports not read = %q, %d", text, down)
	}
}
