package network

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/transport/snmpclient"
	"github.com/inode64/netbrida/internal/transport/snmpclient/snmpfake"
)

const (
	resolveIP        = "192.0.2.51"
	resolveSwitchB   = "sw-b"
	resolveMAC       = "00:00:5e:00:53:02"
	resolveFragment  = "53:02"
	resolveInterface = "ifIndex 2"
	resolveIPv6      = "2001:db8::1"
)

func resolveFixture(t *testing.T) (*functions, *config.Config) {
	t.Helper()

	cfg, err := config.Parse([]byte(locateConfig))
	if err != nil {
		t.Fatal(err)
	}

	level := config.LevelRead
	cfg.Global.MCP.Access = &level
	cfg.Global.State = t.TempDir()
	cfg.Global.DNS.Disabled = true

	_, arp := locateFiles(t)
	agents := locateAgents()

	switchB := agents["192.0.2.25"]
	if switchB == nil {
		t.Fatal("missing switch fixture")
	}

	switchB.Variables = append(switchB.Variables,
		variable(ipNetToMediaPhysAddress+".2.192.0.2.51", snmpclient.TagHexString, "00005e005302"),
		variable(ipNetToMediaPhysAddress+".2.192.0.2.61", snmpclient.TagHexString, "00005e005302"),
		variable(ipNetToMediaPhysAddress+".2.192.0.2.50", snmpclient.TagHexString, "00005e005303"),
		variable(ipNetToPhysicalPhysAddress+".2.2.16.32.1.13.184.0.0.0.0.0.0.0.0.0.0.0.1",
			snmpclient.TagHexString, "00005e005302"),
	)

	return &functions{
		knock:   nil,
		dhcp:    nil,
		dns:     nil,
		poison:  nil,
		ipv6:    nil,
		hostKey: nil, certificate: nil, redirects: nil,
		connect: answering(agents), arp: arp, probe: nil, own: nil, now: nil, wait: nil, listen: nil,
		sys: "", vendorFiles: nil,
	}, cfg
}

func runResolve(t *testing.T, tested *functions, cfg *config.Config, args map[string]any) (string, error) {
	t.Helper()

	resolver := &resolveFunctions{network: tested, run: func(context.Context, ...string) ([]byte, error) {
		return []byte("[]"), nil
	}, now: func() time.Time { return time.Date(2026, time.January, 2, 12, 0, 0, 0, time.UTC) }, leaseFiles: nil}

	return runResolver(t, resolver, cfg, args)
}

func runResolver(t *testing.T, tested *resolveFunctions, cfg *config.Config, args map[string]any) (string, error) {
	t.Helper()

	catalog, err := action.NewCatalog(nil, []*action.Spec{tested.spec()})
	if err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer

	err = catalog.Run(t.Context(), &action.Invocation{
		Config:   cfg,
		Out:      &out,
		Progress: nil,
		Access:   cfg.Access,
		Args:     testArgs(args),
		Device:   "",
		Function: "resolve",
		Limit:    config.LevelRead,
	})

	return out.String(), err
}

func TestResolveBothDirectionsPreservesSourcesAndConflicts(t *testing.T) {
	t.Parallel()

	tested, cfg := resolveFixture(t)
	for _, test := range []struct {
		args map[string]any
		want []addressMatch
	}{
		{args: map[string]any{"ip": testPrinter, paramJSON: true}, want: []addressMatch{
			{IP: testPrinter, MAC: testPrinterMAC, Source: localARPSource, Interface: "eth0"},
			{IP: testPrinter, MAC: "00:00:5e:00:53:03", Source: resolveSwitchB, Interface: resolveInterface},
		}},
		{args: map[string]any{paramMAC: "53-02", paramJSON: true}, want: []addressMatch{
			{IP: resolveIP, MAC: resolveMAC, Source: resolveSwitchB, Interface: resolveInterface},
			{IP: "192.0.2.61", MAC: resolveMAC, Source: resolveSwitchB, Interface: resolveInterface},
			{IP: resolveIPv6, MAC: resolveMAC, Source: resolveSwitchB, Interface: resolveInterface},
		}},
		{args: map[string]any{"ip": resolveIPv6, paramJSON: true}, want: []addressMatch{
			{IP: resolveIPv6, MAC: resolveMAC, Source: resolveSwitchB, Interface: resolveInterface},
		}},
		{args: map[string]any{paramMAC: "00-00-5E-00-53-01", paramJSON: true}, want: []addressMatch{
			{IP: testPrinter, MAC: testPrinterMAC, Source: localARPSource, Interface: "eth0"},
		}},
	} {
		output, err := runResolve(t, tested, cfg, test.args)
		if err != nil {
			t.Fatalf("resolve: %v\n%s", err, output)
		}

		var report addressReport

		err = json.Unmarshal([]byte(output), &report)
		if err != nil {
			t.Fatal(err)
		}

		if !slices.Equal(report.Matches, test.want) || len(report.Notes) != 1 ||
			!strings.Contains(report.Notes[0], "sw-c: neighbor table incomplete or unavailable") {
			t.Errorf("resolve %v = %+v; want matches %+v and the silent switch noted", test.args, report, test.want)
		}
	}
}

func TestResolveLocalWithoutSNMPAndEmptyResults(t *testing.T) {
	t.Parallel()

	tested, cfg := resolveFixture(t)
	tested.connect = func(string, *snmpclient.Options) snmpclient.Agent {
		t.Error("local lookup opened an SNMP connection")

		return snmpfake.Silent()
	}

	output, err := runResolve(t, tested, cfg, map[string]any{"ip": testPrinter, paramLocalOnly: true})
	if err != nil || !strings.Contains(output, testPrinterMAC) || !strings.Contains(output, "SOURCE") {
		t.Fatalf("local resolve = %v\n%s", err, output)
	}

	for _, ip := range []string{"192.0.2.52", "192.0.2.99"} {
		output, err = runResolve(t, tested, cfg, map[string]any{"ip": ip, paramLocalOnly: true, paramJSON: true})
		if err != nil || !strings.Contains(output, `"matches": []`) ||
			!strings.Contains(output, "no matching association") {
			t.Fatalf("empty resolve %s = %v\n%s", ip, err, output)
		}
	}

	cfg.Global.SNMP.Community = ""

	output, err = runResolve(t, tested, cfg, map[string]any{"ip": testPrinter})
	if err != nil || !strings.Contains(output, "no SNMP community") || !strings.Contains(output, testPrinter) {
		t.Fatalf("resolve without community = %v\n%s", err, output)
	}

	cfg.Devices = nil

	output, err = runResolve(t, tested, cfg, map[string]any{"ip": testPrinter})
	if err != nil || !strings.Contains(output, "no switch to read") || !strings.Contains(output, testPrinter) {
		t.Fatalf("resolve without switches = %v\n%s", err, output)
	}
}

func TestResolveValidatesSelectionAndArguments(t *testing.T) {
	t.Parallel()

	tested, cfg := resolveFixture(t)
	for _, args := range []map[string]any{
		{},
		{"ip": "invalid/name"},
		{paramMAC: "zz"},
		{"ip": testPrinter, paramMAC: "53:01"},
		{"ip": testPrinter, paramLocalOnly: true, paramDevices: []string{testSwitchA}},
		{"ip": testPrinter, paramDevices: []string{"unknown"}},
	} {
		_, err := runResolve(t, tested, cfg, args)
		if !errors.Is(err, action.ErrArguments) {
			t.Errorf("resolve %v error = %v; want ErrArguments", args, err)
		}
	}

	output, err := runResolve(
		t,
		tested,
		cfg,
		map[string]any{paramMAC: resolveFragment, paramTag: []string{"jetstream"}},
	)
	if err != nil || !strings.Contains(output, "no matching association") || strings.Contains(output, resolveSwitchB) {
		t.Fatalf("resolve by tag = %v\n%s", err, output)
	}

	level := config.LevelNone

	device, err := cfg.Device(resolveSwitchB)
	if err != nil {
		t.Fatal(err)
	}

	device.MCP.Access = &level

	output, err = runResolve(t, tested, cfg, map[string]any{paramMAC: resolveFragment})
	if err != nil || !strings.Contains(output, "no matching association") || strings.Contains(output, resolveSwitchB) {
		t.Fatalf("resolve with hidden switch = %v\n%s", err, output)
	}
}

type partialNeighbors struct{ snmpclient.Agent }

func (a partialNeighbors) Walk(
	ctx context.Context, root string, bulk bool, each func(snmpclient.Variable) error,
) error {
	err := a.Agent.Walk(ctx, root, bulk, each)
	if err != nil {
		return err
	}

	if root == ipNetToPhysicalPhysAddress {
		return errFixture
	}

	return nil
}

func TestResolveReportsFailedReadsWithoutLosingMatches(t *testing.T) {
	t.Parallel()

	tested, cfg := resolveFixture(t)
	tested.arp = filepath.Join(t.TempDir(), "missing")
	tested.connect = func(string, *snmpclient.Options) snmpclient.Agent {
		return partialNeighbors{Agent: snmpfake.With(map[string]string{
			ipNetToPhysicalPhysAddress + ".1.1.4.192.0.2.60": "0x00005e005302",
			ipNetToMediaPhysAddress + ".1.192.0.2.61":        "0x00005e005302",
		})}
	}

	output, err := runResolve(
		t,
		tested,
		cfg,
		map[string]any{paramMAC: resolveFragment, paramDevices: []string{testSwitchA}},
	)
	if err != nil || !strings.Contains(output, "local ARP unavailable") ||
		!strings.Contains(output, "neighbor table incomplete") || !strings.Contains(output, "192.0.2.60") ||
		!strings.Contains(output, "192.0.2.61") {
		t.Fatalf("resolve with partial read = %v\n%s", err, output)
	}
}

func TestNeighborIndexRejectsMalformedAddresses(t *testing.T) {
	t.Parallel()

	for _, index := range []string{
		"", "0.1.4.192.0.2.1", "1.1.4.192.0.2.256", "1.1.4.192.0.2", "1.1.4.192.0.2.1.8",
		"1.1.5.192.0.2.1", "1.2.4.192.0.2.1", "1.3.4.192.0.2.1", "1.1.4.-1.0.2.1",
	} {
		addr, _ := neighborIndex(index, true)
		if addr.IsValid() {
			t.Errorf("neighbor index %q gave %s", index, addr)
		}
	}

	addr, iface := neighborIndex("2.192.0.2.1", false)
	if addr != netip.MustParseAddr("192.0.2.1") || iface != "2" {
		t.Errorf("legacy neighbor = %s/%s", addr, iface)
	}
}
