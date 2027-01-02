package network

import (
	"errors"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/transport/snmpclient"
	"github.com/inode64/netbrida/internal/transport/snmpclient/snmpfake"
)

// ownCommunity is the community of sw-b in ownConfig, otherSwitch its address and loopName the audit of loops.
const (
	ownCommunity = "fixture-own"
	otherSwitch  = "192.0.2.25"
	loopName     = "loop-audit"
)

func ownConfig() string {
	return strings.Replace(loopConfig, "    address: "+otherSwitch+"\n",
		"    address: "+otherSwitch+"\n    snmp: {community: "+ownCommunity+"}\n", 1)
}

// askedWith runs function and returns the communities each address was asked with.
func (a *audit) askedWith(function string, args map[string]any) (map[string][]string, string, error) {
	a.t.Helper()

	var mutex sync.Mutex

	asked := map[string][]string{}
	tested := a.functions()
	tested.connect = func(host string, options *snmpclient.Options) snmpclient.Agent {
		mutex.Lock()
		defer mutex.Unlock()

		if !slices.Contains(asked[host], options.Community) {
			asked[host] = append(asked[host], options.Community)
		}

		return loopSwitchA()
	}

	output, err := invoke(a.t, nil, tested.specs(), &action.Invocation{
		Config: a.cfg, Out: nil, Progress: nil, Access: nil, Args: testArgs(args), Device: "", Function: function,
		Limit: config.LevelRead,
	})

	return asked, output, err
}

// setCommunity changes the community of sw-b.
func (a *audit) setCommunity(own config.SNMP) {
	a.t.Helper()

	device, err := a.cfg.Device(resolveSwitchB)
	if err != nil {
		a.t.Fatal(err)
	}

	device.SNMP = own
}

// A switch with a community of its own answers no other: each function that reads several has to ask it with that.
func TestNetworkFunctionsAskEachDeviceWithItsCommunity(t *testing.T) {
	t.Parallel()

	for function, args := range map[string]map[string]any{
		"fleet": {}, uniform.Check: {}, "inventory": {}, auditName: {}, loopName: {},
		"resolve": {paramIP: testPrinter}, "locate": {paramMAC: testPrinterMAC},
	} {
		t.Run(function, func(t *testing.T) {
			t.Parallel()

			audit := newAudit(t, ownConfig())
			audit.table("192.0.2.50 00:00:5e:00:53:01 eth0")

			asked, output, err := audit.askedWith(function, args)

			want := map[string][]string{testSwitchAddress: {testCommunity}, otherSwitch: {ownCommunity}}
			if !maps.EqualFunc(asked, want, slices.Equal) {
				t.Fatalf("asked with %v, want %v: %v\n%s", asked, want, err, output)
			}

			if strings.Contains(output, ownCommunity) {
				t.Fatalf("the output shows the community:\n%s", output)
			}
		})
	}
}

// Without the global community, fleet still reads by SNMP the devices that have theirs, and an audit that would
// miss a switch says what is missing.
func TestADeviceKeepsItsCommunityWithoutTheGlobalOne(t *testing.T) {
	t.Parallel()

	audit := newAudit(t, strings.Replace(ownConfig(), "  snmp:\n    community: "+testCommunity+"\n", "", 1))

	asked, output, err := audit.askedWith("fleet", map[string]any{})
	if err != nil || !maps.EqualFunc(asked, map[string][]string{otherSwitch: {ownCommunity}}, slices.Equal) ||
		!strings.Contains(output, "no SNMP community") {
		t.Fatalf("fleet asked with %v: %v\n%s", asked, err, output)
	}

	asked, _, err = audit.askedWith(loopName, map[string]any{})
	if !errors.Is(err, action.ErrNoCommunity) || !strings.Contains(err.Error(), testSwitchA+": ") || len(asked) != 0 {
		t.Fatalf("loop-audit of every switch asked with %v: %v", asked, err)
	}

	_, output, err = audit.askedWith(loopName, map[string]any{paramDevices: []string{resolveSwitchB}})
	if err != nil {
		t.Fatalf("loop-audit of the switch with a community = %v\n%s", err, output)
	}

	audit.setCommunity(config.SNMP{Community: "", CommunityFile: filepath.Join(t.TempDir(), "missing")})

	_, _, err = audit.askedWith(loopName, map[string]any{paramDevices: []string{resolveSwitchB}})
	if err == nil || errors.Is(err, action.ErrNoCommunity) {
		t.Fatalf("loop-audit with a missing community file = %v", err)
	}
}

// The factory community of global.snmp is not reported on the devices read with it. One with a community of its
// own has no reason to take it.
func TestManagementAuditReportsTheGlobalFactoryCommunityOnADeviceWithItsOwn(t *testing.T) {
	t.Parallel()

	audit := newAudit(t, strings.Replace(ownConfig(), testCommunity, communityPublic, 1))
	audit.agents = map[string]*snmpfake.Agent{}
	audit.managed.factory[testSwitchAddress] = []string{communityPublic}
	audit.managed.factory[otherSwitch] = []string{communityPublic}

	checks := map[string]any{paramChecks: []string{checkSNMP}}

	report := audit.managementReport(checks)
	if !slices.Equal(problems(&report), []string{"factory-community|" + resolveSwitchB}) ||
		len(report.Unanswered) != 0 {
		t.Fatalf("own community = %+v", report)
	}

	// One whose own community is a factory one is not reported either, and the run says so.
	audit.setCommunity(config.SNMP{Community: communityPrivate, CommunityFile: ""})
	audit.managed.factory[otherSwitch] = []string{communityPrivate}

	report = audit.managementReport(checks)
	if len(report.Findings) != 0 || !slices.ContainsFunc(report.Notes, func(note string) bool {
		return strings.HasPrefix(note, resolveSwitchB+": its snmp.community is the factory community")
	}) {
		t.Fatalf("own factory community = %+v", report)
	}
}
