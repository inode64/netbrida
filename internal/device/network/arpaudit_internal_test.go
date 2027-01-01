package network

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/transport/dhcpprobe"
	"github.com/inode64/netbrida/internal/transport/snmpclient"
	"github.com/inode64/netbrida/internal/transport/snmpclient/snmpfake"
	"github.com/inode64/netbrida/internal/transport/sshclient"
	"github.com/inode64/netbrida/internal/transport/web"
)

// This host is 192.0.2.1 on eth0 in the audits, and the printer of locateAgents 192.0.2.50.
const (
	testOwnAddress = "192.0.2.1"
	testOwnMAC     = "00:00:5e:00:53:fe"
	// This host is 2001:db8::fe and fe80::fe on eth0 too.
	testOwnAddress6 = "2001:db8::fe"
	testOwnLink     = "fe80::fe"
	testInterface   = "eth0"
	otherInterface  = "eth1"
	learnName       = "arp-learn"
	auditName       = "arp-audit"
	// testSwitchBAddress is the address of sw-b, and firstPortName the ifName of the first port of a switch.
	testSwitchBAddress = "192.0.2.25"
	firstPortName      = `"gi1"`
	testPrinter        = "192.0.2.50"
	testPrinterMAC     = "00:00:5e:00:53:01"
	testNetwork        = "192.0.2.0/24"
	arpHeading         = "IP address       HW type     Flags       HW address            Mask     Device\n"
)

// audit runs one LAN audit as the command line does, at a time the test sets; the interval of loop-audit
// moves the clock on and runs between, and arp-watch plays the frames of each interface.
type audit struct {
	clock  time.Time
	t      *testing.T
	agents map[string]*snmpfake.Agent
	cfg    *config.Config
	// managed is what the devices show management-audit.
	managed managedFakes
	between func()
	played  map[string][]played
	// lost is how many ARP frames the kernel dropped on each interface, which its capture tells once, and
	// lostErr how asking for them fails.
	lost    map[string]int
	lostErr error
	// offers are the DHCP offers each interface hears, and dnsAnswers the response code of each address that
	// answers DNS.
	offers     map[string][]dhcpprobe.Offer
	dnsAnswers map[netip.Addr]int
	// heard6 is what each interface hears from IPv6 routers and DHCPv6 servers, and ipv6Errs how asking them
	// fails on each.
	heard6   map[string]*dhcpprobe.Heard
	ipv6Errs map[string]error
	// knockErr fails asking by ARP, and dhcpErr a DHCP discover.
	knockErr error
	dhcpErr  error
	arp      string
	sys      string
	extra    []ownInterface
	// knocked are the addresses arp-audit asked by ARP; answers, when set, is the ARP table after asking.
	knocked []netip.Addr
	answers []string
	// asked are the addresses rogue-audit asked for DNS.
	asked []netip.Addr
	// probe is what poison-audit hears when it asks names, and sources the addresses it asked from.
	probe   *nameProbe
	sources []nameSource
}

// managedFakes are what the devices show management-audit, by address: the factory communities their agent
// answers, the ports that take connections (host:port), their SSH host key, their HTTPS certificate and
// whether their web only redirects to HTTPS.
type managedFakes struct {
	factory map[string][]string
	// refusal is how an agent answers any community, when it answers them with an error.
	refusal   map[string]error
	ports     map[string]bool
	keys      map[string]sshclient.HostKey
	certs     map[string]web.Certificate
	redirects map[string]bool
}

// played is a frame an interface takes at a time.
type played struct {
	at   time.Time
	data []byte
}

// playedFrames is the capture of one interface: it gives its frames, then ends; lost is how many the kernel
// dropped, and failure how asking for them fails.
type playedFrames struct {
	failure error
	frames  []played
	lost    int
}

func (p *playedFrames) Read() ([]byte, time.Time, error) {
	if len(p.frames) == 0 {
		return nil, time.Time{}, io.EOF
	}

	frame := p.frames[0]
	p.frames = p.frames[1:]

	return frame.data, frame.at, nil
}

func (*playedFrames) Close() error {
	return nil
}

func (p *playedFrames) dropped() (int, error) {
	lost := p.lost
	p.lost = 0

	return lost, p.failure
}

var errNoCapture = errors.New("operation not permitted")

// errNoService is a port that takes no connection.
var errNoService = errors.New("connection refused")

func newAudit(t *testing.T, configText string) *audit {
	t.Helper()

	cfg, err := config.Parse([]byte(configText))
	if err != nil {
		t.Fatal(err)
	}

	cfg.Global.State = t.TempDir()

	return &audit{
		t: t, agents: locateAgents(), cfg: cfg, arp: filepath.Join(t.TempDir(), "arp"), sys: t.TempDir(),
		clock: time.Date(2026, 1, 5, 10, 0, 0, 0, time.UTC), between: func() {}, played: map[string][]played{},
		lost: map[string]int{}, lostErr: nil,
		extra: nil, knocked: nil, answers: nil, knockErr: nil, offers: map[string][]dhcpprobe.Offer{},
		dnsAnswers: map[netip.Addr]int{}, dhcpErr: nil, asked: nil, probe: &nameProbe{answers: nil, notes: nil},
		sources: nil, heard6: map[string]*dhcpprobe.Heard{}, ipv6Errs: map[string]error{},
		managed: managedFakes{
			factory: map[string][]string{}, refusal: map[string]error{}, ports: map[string]bool{},
			keys: map[string]sshclient.HostKey{}, certs: map[string]web.Certificate{}, redirects: map[string]bool{},
		},
	}
}

// table writes the ARP table of this host: address, MAC address and interface per line.
func (a *audit) table(lines ...string) {
	a.t.Helper()

	text := make([]string, 0, 1+len(lines))
	text = append(text, arpHeading)

	for _, line := range lines {
		fields := strings.Fields(line)
		text = append(text, fields[0]+"  0x1  0x2  "+fields[1]+"  *  "+fields[2]+"\n")
	}

	err := os.WriteFile(a.arp, []byte(strings.Join(text, "")), 0o600)
	if err != nil {
		a.t.Fatal(err)
	}
}

func (a *audit) functions() *functions {
	return &functions{
		connect: a.agent, probe: a.managed.probe, hostKey: a.managed.hostKey, certificate: a.managed.certificate,
		redirects: func(_ context.Context, host, _ string) bool { return a.managed.redirects[host] }, sip: nil,
		arp: a.arp, vendorFiles: nil, own: func() ([]ownInterface, error) {
			return append([]ownInterface{{
				name: testInterface, mac: testOwnMAC, addrs: addrList(testOwnAddress, testOwnAddress6, testOwnLink),
				nets: []netip.Prefix{netip.MustParsePrefix(testNetwork)},
			}}, a.extra...), nil
		},
		knock: func(_ context.Context, targets []netip.Addr) error {
			a.knocked = append(a.knocked, targets...)
			if a.answers != nil {
				a.table(a.answers...)
			}

			return a.knockErr
		},
		dhcp: func(_ context.Context, name string, _ time.Duration) ([]dhcpprobe.Offer, error) {
			return a.offers[name], a.dhcpErr
		},
		ipv6: func(_ context.Context, name string, _ time.Duration) (*dhcpprobe.Heard, error) {
			heard := a.heard6[name]
			if heard == nil {
				heard = &dhcpprobe.Heard{Routers: nil, Servers: nil}
			}

			return heard, a.ipv6Errs[name]
		},
		dns: func(_ context.Context, targets []netip.Addr) (map[netip.Addr]int, error) {
			a.asked = targets

			return a.dnsAnswers, nil
		},
		poison: func(_ context.Context, sources []nameSource, _ time.Duration) (*nameProbe, error) {
			a.sources = sources

			return a.probe, nil
		},
		listen: func(name string) ([]frameSource, error) {
			frames, known := a.played[name]
			if !known {
				return nil, fmt.Errorf("capture ARP on %s: %w", name, errNoCapture)
			}

			return []frameSource{&playedFrames{frames: frames, lost: a.lost[name], failure: a.lostErr}}, nil
		},
		now: func() time.Time { return a.clock }, sys: a.sys,
		wait: func(_ context.Context, interval time.Duration) error {
			a.clock = a.clock.Add(interval)
			a.between()

			return nil
		},
		leaseFiles: nil,
	}
}

// agent answers the configured community as the agents of the audit do, and the factory communities of
// managedFakes.
//
//nolint:ireturn // A Connect returns the Agent interface.
func (a *audit) agent(host string, options *snmpclient.Options) snmpclient.Agent {
	refusal := a.managed.refusal[host]
	if refusal != nil {
		return snmpfake.Refusing(refusal)
	}

	if slices.Contains(a.managed.factory[host], options.Community) {
		return snmpfake.With(map[string]string{})
	}

	return answering(a.agents)(host, options)
}

func (m *managedFakes) probe(_ context.Context, host, port string) bool {
	return m.ports[net.JoinHostPort(host, port)]
}

func (m *managedFakes) hostKey(_ context.Context, host string, _ *sshclient.Options) (sshclient.HostKey, error) {
	key, found := m.keys[host]
	if !found {
		return key, errNoService
	}

	return key, nil
}

func (m *managedFakes) certificate(_ context.Context, host, _ string) (web.Certificate, error) {
	certificate, found := m.certs[host]
	if !found {
		return certificate, errNoService
	}

	return certificate, nil
}

func (a *audit) run(args map[string]any) (string, error) {
	a.t.Helper()

	return a.function("arp-audit", args)
}

func (a *audit) watch(args map[string]any) (string, error) {
	a.t.Helper()

	return a.function("arp-watch", args)
}

func (a *audit) loops(args map[string]any) (string, error) {
	a.t.Helper()

	return a.function("loop-audit", args)
}

func (a *audit) function(function string, args map[string]any) (string, error) {
	a.t.Helper()

	return invoke(a.t, nil, a.functions().specs(), &action.Invocation{
		Config: a.cfg, Out: nil, Progress: nil, Access: nil, Args: testArgs(args), Device: "",
		Function: function, Limit: config.LevelRead,
	})
}

// read runs a function for its JSON object, and reads it into report.
func (a *audit) read(function string, args map[string]any, report any) {
	a.t.Helper()

	args[paramJSON] = true

	output, err := a.function(function, args)
	if err != nil {
		a.t.Fatalf("%v\n%s", err, output)
	}

	decode(a.t, output, report)
}

func TestArpAuditRecordsABaselineThenReportsChanges(t *testing.T) {
	t.Parallel()

	audit := newAudit(t, locateConfig)
	audit.table("192.0.2.50 00:00:5e:00:53:01 eth0", "192.0.2.52 00:00:5e:00:53:03 eth0")

	strict := map[string]any{paramStrict: true}

	output, err := audit.run(strict)
	if err != nil || !strings.Contains(output, "first run: baseline of 2 stations recorded") ||
		!strings.Contains(output, "no finding\n0 alerts, 0 warnings") {
		t.Fatalf("first run = %v\n%s", err, output)
	}

	// The printer's address now answers from another MAC address, five minutes after the old one.
	audit.clock = audit.clock.Add(5 * time.Minute)
	audit.table("192.0.2.50 00:00:5e:00:53:09 eth0", "192.0.2.52 00:00:5e:00:53:03 eth0")

	output, err = audit.run(strict)
	if !errors.Is(err, action.ErrFindings) ||
		!strings.Contains(output, "alert     changed  192.0.2.50  00:00:5e:00:53:09  00:00:5e:00:53:01  eth0") {
		t.Fatalf("changed MAC address = %v\n%s", err, output)
	}

	// Two hours later the alert is past recent, and the address holding the new MAC address is no news.
	audit.clock = audit.clock.Add(2 * time.Hour)

	output, err = audit.run(strict)
	if err != nil || !strings.Contains(output, "no finding") {
		t.Fatalf("after recent = %v\n%s", err, output)
	}

	// Back to the first MAC address while the second held it a moment ago.
	audit.clock = audit.clock.Add(5 * time.Minute)
	audit.table("192.0.2.50 00:00:5e:00:53:01 eth0", "192.0.2.52 00:00:5e:00:53:03 eth0")

	output, err = audit.run(strict)
	if !errors.Is(err, action.ErrFindings) || !strings.Contains(output, "alert     flip-flop  192.0.2.50") {
		t.Fatalf("flip-flop = %v\n%s", err, output)
	}
}

func TestArpAuditTellsAReassignmentFromAChange(t *testing.T) {
	t.Parallel()

	audit := newAudit(t, locateConfig)
	audit.table("192.0.2.52 00:00:5e:00:53:03 eth0")

	_, err := audit.run(nil)
	if err != nil {
		t.Fatal(err)
	}

	// A day later DHCP gave the address to another device, and a new device appeared: news, no alert.
	audit.clock = audit.clock.Add(24 * time.Hour)
	audit.table("192.0.2.52 00:00:5e:00:53:04 eth0", "192.0.2.53 02:00:5e:00:53:05 eth0")

	output, err := audit.run(map[string]any{paramStrict: true})
	if err != nil ||
		!strings.Contains(output, "info      reassigned  192.0.2.52  00:00:5e:00:53:04  00:00:5e:00:53:03") ||
		!strings.Contains(output, "random or locally administered MAC address") ||
		!strings.Contains(output, "eth0: 2 stations, 1 new") {
		t.Fatalf("reassignment = %v\n%s", err, output)
	}
}

// sw-b gives in its ARP table the address of this host to a foreign MAC address, and another MAC address
// for the printer than this host has; this host sees one MAC address with two addresses.
func TestArpAuditReadsTheSwitchesAndWarnsOnlyWhenAsked(t *testing.T) {
	t.Parallel()

	audit := newAudit(t, locateConfig)

	switchB, found := audit.agents[testSwitchBAddress]
	if !found || switchB == nil {
		t.Fatal("locateAgents lost sw-b")
	}

	switchB.Variables = append(switchB.Variables,
		variable(ipNetToPhysicalPhysAddress+".2.1.4.192.0.2.1", snmpclient.TagHexString, "00005e0053ee"),
		variable(ipNetToPhysicalPhysAddress+".2.1.4.192.0.2.50", snmpclient.TagHexString, "00005e005308"))

	audit.table("192.0.2.50 00:00:5e:00:53:01 eth0", "192.0.2.60 00:00:5e:00:53:07 eth0",
		"192.0.2.61 00:00:5e:00:53:07 eth0")

	output, err := audit.run(map[string]any{paramStrict: true, "stations": true})

	for _, want := range []string{
		"alert     gateway-claimed  192.0.2.1   00:00:5e:00:53:ee",
		"warning   conflict         192.0.2.50  00:00:5e:00:53:08  00:00:5e:00:53:01  eth0       ARP table of sw-b",
		"warning   multi-ip         192.0.2.60  00:00:5e:00:53:07",
		"holds 192.0.2.60, 192.0.2.61",
		"192.0.2.50  00:00:5e:00:53:01  -       eth0       sw-a gi1",
		"no answer from sw-c",
		"1 alerts, 2 warnings",
	} {
		if !strings.Contains(output, want) {
			t.Errorf("missing %q in\n%s", want, output)
		}
	}

	if !errors.Is(err, action.ErrFindings) || !strings.Contains(err.Error(), "1 alerts") {
		t.Errorf("strict error = %v; want the alert only", err)
	}

	_, err = audit.run(map[string]any{paramStrict: true, paramWarnings: true})
	if !errors.Is(err, action.ErrFindings) || !strings.Contains(err.Error(), "1 alerts, 2 warnings") {
		t.Errorf("strict with warnings error = %v", err)
	}
}

func TestArpAuditLeavesExpectedPairingsAlone(t *testing.T) {
	t.Parallel()

	audit := newAudit(t, locateConfig+"\n")
	audit.cfg.Global.LAN.Expected = []config.Expected{{
		Description: "VRRP", MACs: []string{testPrinterMAC, "00-00-5E-00-53-09"}, IPs: []string{"192.0.2.48/29"},
	}}
	audit.table("192.0.2.50 00:00:5e:00:53:01 eth0", "192.0.2.53 00:00:5e:00:53:01 eth0")

	_, err := audit.run(nil)
	if err != nil {
		t.Fatal(err)
	}

	audit.clock = audit.clock.Add(time.Minute)
	audit.table("192.0.2.50 00:00:5e:00:53:09 eth0", "192.0.2.53 00:00:5e:00:53:01 eth0")

	output, err := audit.run(map[string]any{paramStrict: true, paramWarnings: true})
	if err != nil || !strings.Contains(output, "no finding") {
		t.Fatalf("expected pairings = %v\n%s", err, output)
	}
}

func TestArpAuditWithoutSwitchesReadsThisHostOnly(t *testing.T) {
	t.Parallel()

	audit := newAudit(t, "global:\n  user: admin\n")
	audit.table("192.0.2.50 00:00:5e:00:53:01 eth0", "192.0.2.70 00:00:5e:00:53:02 eth1")

	output, err := audit.run(map[string]any{paramJSON: true})
	if err != nil {
		t.Fatal(err)
	}

	var report arpReport

	err = json.Unmarshal([]byte(output), &report)
	if err != nil || len(report.Stations) != 1 || report.Stations[0].IP != testPrinter ||
		len(report.Findings) != 0 || !strings.Contains(strings.Join(report.Notes, "\n"), "no switch to read") {
		t.Fatalf("JSON = %v\n%s", err, output)
	}

	if strings.Contains(output, `"frames"`) {
		t.Fatalf("an ARP table audit must not report a capture count:\n%s", output)
	}
}

func TestArpAuditWithEmptyCommunityFile(t *testing.T) {
	t.Parallel()

	audit := newAudit(t, loopConfig)
	file := filepath.Join(t.TempDir(), "community")
	audit.cfg.Global.SNMP.Community = ""
	audit.cfg.Global.SNMP.CommunityFile = file
	audit.table("192.0.2.50 00:00:5e:00:53:01 eth0")

	err := os.WriteFile(file, []byte("\r\n"), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	var report arpReport

	audit.read("arp-audit", map[string]any{paramStrict: true}, &report)

	if len(report.Stations) != 1 || report.Stations[0].IP != testPrinter ||
		!slices.Equal(report.Unchecked, []string{kindHostPort, kindNewDevice, kindCrowdedPort, kindMACFlood}) ||
		!slices.Contains(report.Notes, "no SNMP community: the switches are not read") {
		t.Fatalf("local audit with empty community = %+v", report)
	}

	_, err = audit.loops(nil)
	if !errors.Is(err, action.ErrNoCommunity) || !strings.Contains(err.Error(), file) {
		t.Fatalf("loop audit with empty community = %v", err)
	}

	err = os.Remove(file)
	if err != nil {
		t.Fatal(err)
	}

	_, err = audit.run(nil)
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("local audit with missing community file = %v", err)
	}
}

func TestArpAuditFiltersStoredEventsByInterface(t *testing.T) {
	t.Parallel()

	audit := newAudit(t, "global:\n  user: admin\n")
	audit.extra = []ownInterface{{
		name: otherInterface, mac: testOtherMAC, addrs: []netip.Addr{netip.MustParseAddr("192.0.2.2")}, nets: nil,
	}}
	audit.table("192.0.2.50 00:00:5e:00:53:01 eth1")

	args := map[string]any{paramInterface: []string{otherInterface}, paramStrict: true}

	_, err := audit.run(args)
	if err != nil {
		t.Fatal(err)
	}

	audit.clock = audit.clock.Add(time.Minute)
	audit.table("192.0.2.50 00:00:5e:00:53:09 eth1")

	_, err = audit.run(args)
	if !errors.Is(err, action.ErrFindings) {
		t.Fatalf("changed address on eth1 = %v; want ErrFindings", err)
	}

	audit.table()

	args[paramInterface] = []string{testInterface}

	output, err := audit.run(args)
	if err != nil || !strings.Contains(output, "no finding\n0 alerts, 0 warnings") {
		t.Fatalf("eth1 event leaked into the eth0 audit: %v\n%s", err, output)
	}

	args[paramInterface] = []string{otherInterface}

	output, err = audit.run(args)
	if !errors.Is(err, action.ErrFindings) || !strings.Contains(output, "1 alerts, 0 warnings") {
		t.Fatalf("eth1 lost its recent event: %v\n%s", err, output)
	}
}

func TestArpAuditRefusesBadArgumentsAndAStrangeState(t *testing.T) {
	t.Parallel()

	audit := newAudit(t, locateConfig)
	audit.table("192.0.2.50 00:00:5e:00:53:01 eth0")

	for _, args := range []map[string]any{
		{paramInterface: []string{"wlan9"}}, {paramRecent: "forever"}, {paramRecent: "8d"}, {paramRecent: "10s"},
	} {
		_, err := audit.run(args)
		if !errors.Is(err, action.ErrArguments) {
			t.Errorf("arp-audit %v error = %v; want ErrArguments", args, err)
		}
	}

	err := os.WriteFile(filepath.Join(audit.cfg.Global.State, stateFile), []byte(`{"version": 9}`), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	_, err = audit.run(nil)
	if !errors.Is(err, errState) || !strings.Contains(err.Error(), "move it away") {
		t.Errorf("arp-audit with a newer state error = %v", err)
	}
}

func TestArpIndexReadsOnlyIPv4(t *testing.T) {
	t.Parallel()

	for index, want := range map[string]string{
		"2.1.4.192.0.2.1": "192.0.2.1",
		"2.2.16.32.1.13.184.0.0.0.0.0.0.0.0.0.0.0.1": "",
		"2.1.3.192.0.2": "",
	} {
		addr, ok := arpIndex(index, true)
		if got := map[bool]string{true: addr.String(), false: ""}[ok]; got != want {
			t.Errorf("arpIndex(%s, physical) = %q; want %q", index, got, want)
		}
	}

	if addr, ok := arpIndex("7.192.0.2.8", false); !ok || addr.String() != "192.0.2.8" {
		t.Errorf("arpIndex(ipNetToMedia) = %v, %t", addr, ok)
	}
}

// The state keeps where a run that read every switch saw an address, sw-b, which the client may not read.
func TestAuditsDoNotNameASwitchOfTheStateTheCallerMayNotRead(t *testing.T) {
	t.Parallel()

	audit := newAudit(t, strings.NewReplacer("global:\n", "global:\n  mcp: {access: read}\n",
		"address: 192.0.2.25\n", "address: 192.0.2.25\n    mcp: {access: none}\n").Replace(loopConfig))
	audit.agents = map[string]*snmpfake.Agent{
		testSwitchAddress: loopSwitchA(),
		testSwitchBAddress: snmpfake.With(map[string]string{
			sysUpTime: "1000", dot1dBasePortIfIndex + ".1": "1", ifName + ".1": firstPortName,
			dot1qTpFdbPort + ".1.0.0.94.0.83.119": "1",
		}),
	}
	audit.table("192.0.2.77 00:00:5e:00:53:77 eth0")

	_, err := audit.learn(map[string]any{paramDuration: "0s"})
	if err != nil {
		t.Fatal(err)
	}

	_, err = audit.run(nil)
	if err != nil {
		t.Fatal(err)
	}

	audit.clock = audit.clock.Add(time.Minute)
	audit.table("192.0.2.77 00:00:5e:00:53:78 eth0")

	for function, args := range map[string]map[string]any{learnName: {paramList: true}, auditName: {}} {
		output, err := invoke(t, nil, audit.functions().specs(), &action.Invocation{
			Config: audit.cfg, Out: nil, Progress: nil, Access: audit.cfg.Access, Args: testArgs(args), Device: "",
			Function: function, Limit: config.LevelRead,
		})
		if err != nil || strings.Contains(output, resolveSwitchB) ||
			!strings.Contains(output, "you may not read) gi1") {
			t.Errorf("%s = %v\n%s", function, err, output)
		}
	}
}

func TestARPAuditOfAnInterfaceTellsNoStationOfAnother(t *testing.T) {
	t.Parallel()

	audit := newAudit(t, strings.Split(loopConfig, "devices:")[0]+"devices: {}\n")
	audit.extra = []ownInterface{{
		name: otherInterface, mac: testOtherMAC, addrs: addrList("198.51.100.1"), nets: nil,
	}}
	audit.table("192.0.2.50 00:00:5e:00:53:01 eth0")

	_, err := audit.learn(map[string]any{paramDuration: "0s"})
	if err != nil {
		t.Fatal(err)
	}

	audit.clock = audit.clock.Add(time.Minute)
	audit.table("192.0.2.50 00:00:5e:00:53:01 eth0", "198.51.100.9 00:00:5e:00:53:44 eth1")

	for asked, told := range map[string]bool{otherInterface: true, testInterface: false} {
		output, err := audit.run(map[string]any{paramInterface: []string{asked}})
		if err != nil || strings.Contains(output, kindNewStation) != told {
			t.Errorf("arp-audit of %s = %v\n%s", asked, err, output)
		}
	}
}

// A MAC address two ports of a switch hold, in two VLANs, has the same place on every run.
func TestSwitchViewTakesTheSamePortOfTwoAlike(t *testing.T) {
	t.Parallel()

	reader := &switchReader{state: t.TempDir(), host: testSwitchAddress, agent: snmpfake.With(map[string]string{
		dot1dBasePortIfIndex + ".1": "1", dot1dBasePortIfIndex + ".2": "2", ifName + ".1": firstPortName,
		ifName + ".2": `"gi2"`, dot1qTpFdbPort + ".1.0.0.94.0.83.1": "1", dot1qTpFdbPort + ".2.0.0.94.0.83.1": "2",
	})}

	// The order of the readings is that of a map: 30 of them give both.
	for range 30 {
		found := readBridge(t.Context(), reader, addrList(testPrinter)[0])
		view := &switchView{
			where:      map[string]edge{},
			arp:        nil,
			names:      map[string]map[int]string{},
			asked:      nil,
			unanswered: nil,
			blind:      nil,
			partial:    nil,
			learned:    map[string]bool{},
			held:       map[string][]string{},
			uplinks:    nil,
		}
		view.add(testSwitchA, &found, nil, &noter{req: nil, notes: nil})

		if place := view.where["00:00:5e:00:53:01"].place; place != testSwitchA+" gi1" {
			t.Fatalf("place = %q; want the first port", place)
		}
	}
}
