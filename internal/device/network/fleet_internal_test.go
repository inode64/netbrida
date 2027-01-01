package network

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/transport/sipclient"
	"github.com/inode64/netbrida/internal/transport/snmpclient"
	"github.com/inode64/netbrida/internal/transport/snmpclient/snmpfake"
)

// Families of the test catalogs.
const (
	famX   = "fam-x"
	apcNMC = "apc-nmc"
)

const fleetConfig = `global:
  user: admin
  password: Secret123
  snmp:
    community: fixture-ro
devices:
  sw-a:
    address: 192.0.2.20
    type: switch
  ups-a:
    address: 192.0.2.21
    type: ups
    family: apc-nmc
    tags: [site-a, power]
  ups-b:
    address: 192.0.2.22
    type: ups
    tags: [site-b, power]
  bmc-a:
    address: 192.0.2.23
    type: bmc
  sw-paused:
    address: 192.0.2.25
    type: switch
    disabled: true
  sw-hidden:
    address: 192.0.2.24
    type: switch
`

func variable(oid, kind, value string) snmpclient.Variable {
	return snmpclient.Variable{OID: strings.TrimPrefix(oid, "."), Type: kind, Value: value}
}

// fleetAgents are a switch with a labelled port down, an APC card with alarms in both MIBs, and nothing else:
// ups-b answers only on its web port and bmc-a not at all.
func fleetAgents() map[string]*snmpfake.Agent {
	port := func(index, kind, admin, oper string) []snmpclient.Variable {
		return []snmpclient.Variable{
			variable(ifType+"."+index, snmpclient.TagInteger, kind),
			variable(ifAdminStatus+"."+index, snmpclient.TagInteger, admin),
			variable(ifOperStatus+"."+index, snmpclient.TagInteger, oper),
		}
	}

	switchVariables := []snmpclient.Variable{
		// 41 days and 3 hours, in hundredths of a second.
		variable(sysUpTime, snmpclient.TagTimeTicks, "355320000"),
		variable(ifName+".2", snmpclient.TagString, "gi2"),
		variable(ifAlias+".2", snmpclient.TagHexString, hex.EncodeToString([]byte("cámara-patio"))),
		variable(ifName+".5", snmpclient.TagString, "gi5"),
	}
	for _, ports := range [][]snmpclient.Variable{
		port("1", "6", "1", "1"), port("2", "6", "1", "2"), port("3", "6", "2", "2"), port("4", "24", "1", "1"),
		port("5", "117", "1", "2"),
	} {
		switchVariables = append(switchVariables, ports...)
	}

	return map[string]*snmpfake.Agent{
		testSwitchAddress: {Variables: switchVariables},
		"192.0.2.21": {Variables: []snmpclient.Variable{
			variable(sysUpTime, snmpclient.TagTimeTicks, "30000"),
			variable(apcBattery, snmpclient.TagInteger, "2"), variable(apcReplace, snmpclient.TagInteger, "2"),
			variable(apcOutput, snmpclient.TagInteger, "3"), variable(upsAlarmsPresent, snmpclient.TagInteger, "1"),
			variable(upsAlarmDescr+".1", snmpclient.TagOID, upsWellKnown+"2"),
		}},
	}
}

// runInFleet runs function of tested and extra over fleetConfig, with a fixed family for each kind, as a
// caller with limit on every device but bmc-a, which it may not see. progress, when not nil, gets each status.
func runInFleet(t *testing.T, tested *functions, extra []*action.Spec, function string, limit config.Level,
	args map[string]any, progress func(string),
) (string, error) {
	t.Helper()

	return runInFleetIn(t.Context(), t, tested, extra, function, limit, args, progress)
}

func runInFleetIn(ctx context.Context, t *testing.T, tested *functions, extra []*action.Spec, function string,
	limit config.Level, args map[string]any, progress func(string),
) (string, error) {
	t.Helper()

	cfg, err := config.Parse([]byte(fleetConfig))
	if err != nil {
		t.Fatal(err)
	}

	cfg.Global.DNS.Disabled = true
	cfg.Global.DHCP.Type = config.DHCPNone

	return invokeIn(ctx, t, []action.Kind{
		{Resolve: fixedFamily(famX), Kind: config.KindSwitch, Families: []string{famX}},
		{Resolve: fixedFamily(apcNMC), Kind: config.KindUPS, Families: []string{apcNMC}},
		{Resolve: nil, Kind: config.KindBMC, Families: []string{testBMCFamily}},
	}, append(tested.specs(), extra...), &action.Invocation{
		Config: cfg, Out: nil, Args: testArgs(args), Device: "", Function: function, Limit: limit,
		Progress: progress,
		Access: func(device *config.Device) config.Level {
			if device.Address == testBMCAddress {
				return config.LevelNone
			}

			return limit
		},
	})
}

func fixedFamily(name string) action.Resolver {
	return func(context.Context, *config.Config, string, *config.Device) (string, error) { return name, nil }
}

func runFleet(t *testing.T, args map[string]any) (string, []string, error) {
	t.Helper()

	tested := &functions{
		knock:   nil,
		dhcp:    nil,
		dns:     nil,
		poison:  nil,
		ipv6:    nil,
		hostKey: nil, certificate: nil, redirects: nil, sip: nil,
		connect: answering(fleetAgents()),
		probe:   func(_ context.Context, host, port string) bool { return host == "192.0.2.22" && port == "443" },
		arp:     "", vendorFiles: nil, own: nil, now: nil, wait: nil, sys: "", listen: nil,
		leaseFiles: nil,
	}

	var (
		lock   sync.Mutex
		status []string
	)

	output, err := runInFleet(t, tested, nil, "fleet", config.LevelRead, args, func(line string) {
		lock.Lock()
		defer lock.Unlock()

		status = append(status, line)
	})

	return output, status, err
}

func TestFleetSummarizesEachDeviceInOneLine(t *testing.T) {
	t.Parallel()

	output, status, err := runFleet(t, map[string]any{"parallel": 2})
	if err != nil {
		t.Fatalf("fleet: %v\n%s", err, output)
	}

	want := []string{
		`^bmc-a +bmc +- +DOWN +-$`,
		`^sw-a +switch +fam-x +up +41d3h +ports 1/4 up; down: gi2 \(cámara-patio\)$`,
		`^ups-a +ups +apc-nmc +up +5m +UPS ALARM: battery needs replacing; on battery$`,
		`^ups-b +ups +apc-nmc +up \(tcp/443, no SNMP\) +-$`,
		`^4 devices: 3 answer, 1 down, 1 UPS alarms$`,
	}

	lines := strings.Split(strings.TrimSuffix(output, "\n"), "\n")
	if len(lines) != len(want) {
		t.Fatalf("fleet output has %d lines; want %d:\n%s", len(lines), len(want), output)
	}

	for index, pattern := range want {
		if !regexp.MustCompile(pattern).MatchString(lines[index]) {
			t.Fatalf("line %d = %q; want %s", index, lines[index], pattern)
		}
	}

	if !strings.Contains(strings.Join(status, "\n"), "fleet: 4 of 4 devices") {
		t.Fatalf("progress %q", status)
	}
}

func TestFleetTakesOnlyDevicesTheCallerReads(t *testing.T) {
	t.Parallel()

	output, _, err := runFleet(t, map[string]any{paramDevices: []string{"ups-a", testSwitchA}})
	if err != nil || !strings.HasPrefix(output, "ups-a ") ||
		!strings.HasSuffix(output, "2 devices: 2 answer, 0 down, 1 UPS alarms\n") {
		t.Fatalf("fleet of ups-a and sw-a = %q, %v", output, err)
	}

	for _, name := range []string{"sw-hidden", "missing"} {
		_, _, err = runFleet(t, map[string]any{paramDevices: []string{name}})
		if !errors.Is(err, action.ErrArguments) || !strings.Contains(err.Error(), "no device called") {
			t.Fatalf("fleet of %s error = %v", name, err)
		}
	}

	_, _, err = runFleet(t, map[string]any{"parallel": 33})
	if !errors.Is(err, action.ErrArguments) {
		t.Fatalf("fleet with 33 at once error = %v", err)
	}
}

func TestFleetReportsJSONAndFailsWhenStrict(t *testing.T) {
	t.Parallel()

	output, _, err := runFleet(t, map[string]any{paramJSON: true, paramStrict: true})
	if !errors.Is(err, action.ErrFindings) ||
		!strings.Contains(err.Error(), "1 devices down, 1 UPS alarms, 1 described ports down") {
		t.Fatalf("strict fleet error = %v", err)
	}

	var report fleetReport

	err = json.Unmarshal([]byte(output), &report)
	if err != nil {
		t.Fatalf("fleet JSON: %v\n%s", err, output)
	}

	if len(report.Devices) != 4 || report.Answer != 3 || report.Down != 1 || report.Alarms != 1 ||
		report.PortsDown != 1 || report.Devices[1].Name != testSwitchA || report.Devices[1].PortsDown != 1 {
		t.Fatalf("fleet report = %+v", report)
	}

	// Without strict the same problems are only reported.
	_, _, err = runFleet(t, map[string]any{paramJSON: true})
	if err != nil {
		t.Fatalf("fleet JSON error = %v", err)
	}
}

func partialPortAgent(admin, oper string) *snmpfake.Agent {
	values := map[string]string{
		sysUpTime: "10000", ifType + ".1": "6", ifAdminStatus + ".1": "1", ifOperStatus + ".1": "1",
		ifType + ".2": "117", ifName + ".2": `"gi2"`, ifAlias + ".2": `"camera"`,
		ifType + ".3": "135",
	}
	if admin != "" {
		values[ifAdminStatus+".2"] = admin
	}

	if oper != "" {
		values[ifOperStatus+".2"] = oper
	}

	return snmpfake.With(values)
}

func TestFleetReportsPartialPortStateWithoutInventingAnOutage(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name, admin, oper string
		up                int
	}{
		{name: "missing link", admin: "1", oper: "", up: 1},
		{name: "unknown link", admin: "1", oper: "4", up: 1},
		{name: "invalid link", admin: "1", oper: "99", up: 1},
		{name: "missing admin on down port", admin: "", oper: "2", up: 1},
		{name: "missing admin on up port", admin: "", oper: "1", up: 2},
		{name: "invalid admin", admin: "99", oper: "2", up: 1},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			tested := new(functions)
			tested.connect = answering(map[string]*snmpfake.Agent{
				testSwitchAddress: partialPortAgent(test.admin, test.oper),
			})
			args := map[string]any{paramType: string(config.KindSwitch), paramJSON: true, paramStrict: true}

			output, err := runInFleet(t, tested, nil, "fleet", config.LevelRead, args, nil)
			if !errors.Is(err, action.ErrFindings) {
				t.Fatalf("strict fleet error = %v, want ErrFindings\n%s", err, output)
			}

			var report fleetReport

			err = json.Unmarshal([]byte(output), &report)
			if err != nil {
				t.Fatal(err)
			}

			want := fmt.Sprintf("ports %d/2 up; incomplete port states: 1", test.up)
			if len(report.Devices) != 1 || report.Unread != 1 || report.PortsDown != 0 ||
				!report.Devices[0].Unread || report.Devices[0].PortsDown != 0 || report.Devices[0].Detail != want {
				t.Fatalf("partial port reading counted incorrectly:\n%s", output)
			}
		})
	}
}

func TestFleetKeepsConfirmedOutagesAlongsideIncompletePorts(t *testing.T) {
	t.Parallel()

	agent := snmpfake.Lines(
		ifType+".1 6", ifAdminStatus+".1 1", ifOperStatus+".1 2", ifName+`.1 "gi1"`, ifAlias+`.1 "server"`,
		ifType+".2 6", ifAdminStatus+".2 1", ifName+`.2 "gi2"`, ifAlias+`.2 "camera"`,
		ifType+".3 6", ifOperStatus+".3 2",
		ifType+".4 6", ifAdminStatus+".4 2", ifOperStatus+".4 2", ifAlias+`.4 "spare"`,
	)

	text, down, unread := ports(t.Context(), agent)
	if !unread || down != 1 || !strings.Contains(text, "down: gi1 (server)") ||
		!strings.Contains(text, "incomplete port states: 2") {
		t.Fatalf("mixed port states = %q, down %d, unread %t", text, down, unread)
	}
}

func TestFleetNarrowsByTypeAndTags(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		args map[string]any
		want string
	}{
		{args: map[string]any{paramType: "ups"}, want: "ups-a ups-b"},
		{args: map[string]any{paramTag: []string{"power"}}, want: "ups-a ups-b"},
		{args: map[string]any{paramTag: []string{"power", "site-b"}}, want: "ups-b"},
		{args: map[string]any{paramType: "switch", paramDevices: []string{testSwitchA, "ups-a"}}, want: testSwitchA},
	} {
		output, _, err := runFleet(t, test.args)
		if err != nil {
			t.Fatalf("fleet %v: %v", test.args, err)
		}

		var names []string

		for line := range strings.Lines(output) {
			if name, _, found := strings.Cut(line, " "); found && !strings.HasSuffix(name, ":") &&
				!strings.HasPrefix(line, "1 device") && !strings.HasPrefix(line, "2 devices") {
				names = append(names, name)
			}
		}

		if strings.Join(names, " ") != test.want {
			t.Fatalf("fleet %v listed %q; want %s:\n%s", test.args, names, test.want, output)
		}
	}

	for _, args := range []map[string]any{{paramType: "router"}, {paramTag: []string{"site-c"}}} {
		_, _, err := runFleet(t, args)
		if !errors.Is(err, action.ErrArguments) {
			t.Fatalf("fleet %v error = %v; want ErrArguments", args, err)
		}
	}
}

func TestUPSAlarmReadsEitherMIB(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name      string
		want      string
		variables []snmpclient.Variable
		alarm     bool
		unread    bool
	}{
		{
			name: "nothing", variables: []snmpclient.Variable{variable(sysUpTime, snmpclient.TagTimeTicks, "1")},
			want: "UPS: no PowerNet-MIB or UPS-MIB alarm data", alarm: false, unread: true,
		},
		{name: "trim", variables: []snmpclient.Variable{
			variable(apcBattery, snmpclient.TagInteger, "2"), variable(apcOutput, snmpclient.TagInteger, "12"),
		}, want: "UPS ok: on smart trim", alarm: false, unread: false},
		{name: "rfc1628", variables: []snmpclient.Variable{
			variable(upsAlarmsPresent, snmpclient.TagInteger, "2"),
			variable(upsAlarmDescr+".3", snmpclient.TagOID, upsWellKnown+"3"),
			variable(upsAlarmDescr+".4", snmpclient.TagOID, "1.3.6.1.4.1.99999.1"),
		}, want: "UPS ALARM: low battery; alarm 1.3.6.1.4.1.99999.1", alarm: true, unread: false},
		{name: "clear", variables: []snmpclient.Variable{
			variable(apcBattery, snmpclient.TagInteger, "2"), variable(apcReplace, snmpclient.TagInteger, "1"),
			variable(apcOutput, snmpclient.TagInteger, "2"), variable(upsAlarmsPresent, snmpclient.TagInteger, "0"),
		}, want: "UPS ok", alarm: false, unread: false},
	} {
		text, alarm, unread := upsAlarm(t.Context(), &snmpfake.Agent{Variables: test.variables})
		if text != test.want || alarm != test.alarm || unread != test.unread {
			t.Fatalf("%s: upsAlarm = %q, %t, %t; want %q, %t, %t", test.name, text, alarm, unread, test.want,
				test.alarm, test.unread)
		}
	}
}

func TestCompactShowsTheTwoLargestUnits(t *testing.T) {
	t.Parallel()

	for ticks, want := range map[string]string{"355320000": "41d3h", "1872000": "5h12m", "42000": "7m", "x": "-"} {
		if got := uptime([]snmpclient.Variable{variable(sysUpTime, snmpclient.TagTimeTicks, ticks)}); got != want {
			t.Fatalf("uptime(%s) = %q; want %q", ticks, got, want)
		}
	}
}

// phoneFleetConfig has phones without a user: they log in nowhere. phone-b names no family, phone-c
// carries the port of its web, phone-e answers SIP on a port of its own, and phone-f only to its own user.
const phoneFleetConfig = `global:
  snmp:
    community: fixture-ro
devices:
  phone-a:
    address: 192.0.2.70
    type: phone
    family: yealink
  phone-b:
    address: 192.0.2.71
    type: phone
  phone-c:
    address: 192.0.2.72:8080
    type: phone
    family: yealink
  phone-d:
    address: 192.0.2.73
    type: phone
    family: panasonic
  phone-e:
    address: 192.0.2.74
    type: phone
    family: sip
    sip:
      port: 5066
  phone-f:
    address: 192.0.2.75
    type: phone
    family: yealink
    sip:
      user: "100"
`

// phoneFunctions answers SIP OPTIONS as every phone but phone-c and phone-d, and the web of phone-c; SNMP fails
// the test.
func phoneFunctions(t *testing.T) *functions {
	t.Helper()

	agents := map[string]string{
		"@192.0.2.70:5060": "Yealink SIP-T42U 108.86.0.70", "@192.0.2.71:5060": "Grandstream HT812 1.0.3.7",
		"@192.0.2.74:5066": "Fanvil X301 2.12.4.5 00005e005302", "100@192.0.2.75:5060": "Yealink SIP-T42U 108.87.0.20",
	}

	return &functions{
		knock: nil, dhcp: nil, dns: nil, poison: nil, ipv6: nil,
		hostKey: nil, certificate: nil, redirects: nil, arp: "", vendorFiles: nil, own: nil, now: nil, wait: nil,
		sys: "", listen: nil,
		connect: func(host string, _ *snmpclient.Options) snmpclient.Agent {
			t.Errorf("SNMP asked phone %s", host)

			return snmpfake.Silent()
		},
		probe: func(_ context.Context, host, port string) bool { return host == "192.0.2.72" && port == "8080" },
		sip: func(_ context.Context, host, port, user string) (*sipclient.Answer, error) {
			agent, found := agents[user+"@"+net.JoinHostPort(host, port)]
			if !found {
				return nil, sipclient.ErrNoAnswer
			}

			return &sipclient.Answer{
				Headers: map[string]string{"user-agent": agent}, Reason: "OK", Local: "192.0.2.1:40000", Took: 0,
				Status: 200, Sent: 1,
			}, nil
		},
		leaseFiles: nil,
	}
}

// Phones are asked by SIP OPTIONS and never by SNMP; one that does not answer SIP is down, even with its web up.
func TestFleetAsksPhonesBySIP(t *testing.T) {
	t.Parallel()

	cfg, err := config.Parse([]byte(phoneFleetConfig))
	if err != nil {
		t.Fatal(err)
	}

	cfg.Global.DNS.Disabled = true
	cfg.Global.DHCP.Type = config.DHCPNone

	output, err := invoke(t, []action.Kind{
		{
			Resolve: fixedFamily(
				"grandstream",
			),
			Kind:     config.KindPhone,
			Families: []string{"yealink", "grandstream", "panasonic", "sip"},
		},
	}, phoneFunctions(t).specs(), &action.Invocation{
		Config: cfg, Out: nil, Args: testArgs(nil), Device: "", Function: "fleet", Limit: config.LevelRead,
		Progress: nil, Access: nil,
	})
	if err != nil {
		t.Fatalf("fleet: %v\n%s", err, output)
	}

	want := []string{
		`^phone-a +phone +yealink +up \(sip\) +- +Yealink SIP-T42U 108\.86\.0\.70$`,
		`^phone-b +phone +grandstream +up \(sip\) +- +Grandstream HT812 1\.0\.3\.7$`,
		`^phone-c +phone +yealink +DOWN \(no SIP, tcp/8080 open\) +- *$`,
		`^phone-d +phone +panasonic +DOWN \(no SIP\) +- *$`,
		`^phone-e +phone +sip +up \(sip\) +- +Fanvil X301 2\.12\.4\.5 00005e005302$`,
		`^phone-f +phone +yealink +up \(sip\) +- +Yealink SIP-T42U 108\.87\.0\.20$`,
		`^6 devices: 4 answer, 2 down, 0 UPS alarms$`,
	}

	lines := strings.Split(strings.TrimSuffix(output, "\n"), "\n")
	if len(lines) != len(want) {
		t.Fatalf("fleet output has %d lines; want %d:\n%s", len(lines), len(want), output)
	}

	for index, pattern := range want {
		if !regexp.MustCompile(pattern).MatchString(lines[index]) {
			t.Errorf("line %d = %q; want %s", index, lines[index], pattern)
		}
	}
}
