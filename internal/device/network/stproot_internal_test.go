package network

import (
	"slices"
	"strings"
	"testing"

	"github.com/inode64/netbrida/internal/transport/snmpclient/snmpfake"
)

const (
	// rootMAC is the bridge of sw-a, root of the spanning tree with the default priority, 32768.
	rootMAC   = "00:00:5e:00:53:a0"
	rootID    = "0x800000005e0053a0"
	rogueRoot = "0x000000005e005366"
)

// rootAudit is loop-audit of sw-a, root of the spanning tree, with stp_root set to root; during the interval
// the root becomes next, unless it is empty.
func rootAudit(t *testing.T, root, next string) *audit {
	t.Helper()

	text := strings.Replace(loopConfig, "    community: fixture-ro\n",
		"    community: fixture-ro\n  lan:\n    stp_root: '"+root+"'\n", 1)
	audit := newAudit(t, text)
	values := loopValuesA()
	values[stpDesignatedRoot], values[baseBridgeAddress] = rootID, "0x00005e0053a0"
	agent := snmpfake.With(values)
	audit.agents = map[string]*snmpfake.Agent{testSwitchAddress: agent}
	audit.between = func() {
		if next != "" {
			// Set keeps the type of the object, here hexadecimal.
			agent.Set(stpDesignatedRoot, strings.TrimPrefix(next, "0x"))
		}
	}

	return audit
}

func (a *audit) loopReport() loopReport {
	a.t.Helper()

	var report loopReport

	a.read("loop-audit", map[string]any{}, &report)

	return report
}

func TestLoopAuditChecksTheRootOfTheSpanningTree(t *testing.T) {
	t.Parallel()

	// sw-a is the root, named by the switch or by the MAC address of its bridge.
	for _, root := range []string{testSwitchA, strings.ToUpper(rootMAC)} {
		report := rootAudit(t, root, "").loopReport()
		if len(report.Findings) != 0 ||
			!slices.Contains(report.Notes, "spanning tree root "+rootMAC+", priority 32768: sw-a") {
			t.Errorf("stp_root %s = %+v", root, report)
		}
	}

	// A host with priority 0 takes the root over.
	report := rootAudit(t, testSwitchA, rogueRoot).loopReport()

	at := slices.IndexFunc(report.Findings, func(item reportedFinding) bool { return item.Kind == kindSTPRoot })
	if at < 0 || report.Findings[at].Problem != "stp-root|00:00:5e:00:53:66" ||
		report.Findings[at].Previous != rootMAC || report.Findings[at].Where != testSwitchA ||
		report.Findings[at].Detail != "root bridge with priority 0, not sw-a (global.lan.stp_root)" ||
		report.Alerts != 1 {
		t.Errorf("rogue root = %+v", report)
	}
}

func TestLoopAuditTellsWhenTheRootIsNotChecked(t *testing.T) {
	t.Parallel()

	// sw-b, the root of the configuration, does not answer.
	report := rootAudit(t, "sw-b", rogueRoot).loopReport()
	if len(report.Findings) != 0 || !slices.Contains(report.Notes,
		"global.lan.stp_root sw-b was not read: the root of the spanning tree is not checked") {
		t.Errorf("stp_root sw-b = %+v", report)
	}

	// With STP off a switch reports itself, or anything, as root.
	audit := rootAudit(t, testSwitchA, rogueRoot)

	agent, found := audit.agents[testSwitchAddress]
	if !found || agent == nil {
		t.Fatal("rootAudit lost sw-a")
	}

	for _, port := range []string{"1", "2", "3", "24"} {
		agent.Set(stpPortEnable+"."+port, stpPortDisabled)
	}

	report = audit.loopReport()
	if slices.ContainsFunc(report.Findings, func(item reportedFinding) bool { return item.Kind == kindSTPRoot }) ||
		slices.ContainsFunc(report.Notes, func(note string) bool { return strings.HasPrefix(note, "spanning tree") }) {
		t.Errorf("STP off = %+v", report)
	}
}

// IEEE8021-MSTP-MIB hangs from arc 6 of ieee802dot1mibs, and ieee8021MstpDesignatedRoot is column 7 of its MstpTable.
const mstpRootColumn = ".1.3.111.2.802.1.1.6.1.2.1.7"

// sw-a gives the roots of its MSTP instances: instance 1 is sw-a, as stp_root says, and a host with priority 0
// took instance 2 over, unless stp_instance_roots names it.
func TestLoopAuditChecksTheRootOfEachMSTPInstance(t *testing.T) {
	t.Parallel()

	mstpAudit := func(lan string) *audit {
		audit := newAudit(t, strings.Replace(loopConfig, "    community: fixture-ro\n",
			"    community: fixture-ro\n  lan:\n"+lan, 1))
		values := loopValuesA()
		values[stpDesignatedRoot], values[baseBridgeAddress] = rootID, "0x00005e0053a0"
		values[mstpRootColumn+".1.0"], values[mstpRootColumn+".1.1"] = rootID, rootID
		values[mstpRootColumn+".1.2"] = rogueRoot
		audit.agents = map[string]*snmpfake.Agent{testSwitchAddress: snmpfake.With(values)}

		return audit
	}

	report := mstpAudit("    stp_root: sw-a\n").loopReport()
	if len(report.Findings) != 1 || report.Findings[0].Problem != "stp-root|00:00:5e:00:53:66" ||
		report.Findings[0].Detail != "root bridge of MSTP instance 2 with priority 0, not sw-a (global.lan.stp_root)" ||
		!slices.Contains(report.Notes, "spanning tree root of MSTP instance 1 "+rootMAC+", priority 32768: sw-a") {
		t.Errorf("instance 2 taken over = %+v", report)
	}

	report = mstpAudit("    stp_root: sw-a\n    stp_instance_roots: {2: '00:00:5e:00:53:66'}\n").loopReport()
	if len(report.Findings) != 0 {
		t.Errorf("stp_instance_roots = %+v", report)
	}

	// A switch without IEEE8021-MSTP-MIB is noted.
	report = rootAudit(t, testSwitchA, "").loopReport()
	if !slices.Contains(report.Notes, "sw-a: no IEEE8021-MSTP-MIB, so only the root of the common spanning tree "+
		"is read, not those of MSTP instances or of each VLAN") {
		t.Errorf("without the MIB = %+v", report.Notes)
	}
}
