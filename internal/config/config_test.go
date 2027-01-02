package config_test

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/inode64/netbrida/internal/config"
)

const sample = `# Shared settings.
global:
  user: admin
  password_file: PASSFILE
  management: [192.0.2.2]
  mcp:
    access: read

devices:
  # The core switch.
  sw-core:
    address: 192.0.2.10
    type: switch
    family: dlink-dgs1210
    description: Core switch of the first rack, which joins the servers, the storage and the uplink to the building
    tags: [rack-1, core]
    mcp:
      access: write
  ups1:
    address: 192.0.2.20
    type: ups
    user: apc
    password: ups-secret
    mcp:
      access: none
`

// writeConfig writes sample, with the path of its password file, to an owner-only file.
func writeConfig(t *testing.T) string {
	t.Helper()

	dir := t.TempDir()
	passFile := filepath.Join(dir, "common.pass")

	err := os.WriteFile(passFile, []byte("CommonPass1\n"), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(dir, "netbrida.yaml")

	err = os.WriteFile(path, []byte(strings.ReplaceAll(sample, "PASSFILE", passFile)), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	return path
}

func TestLoadResolvesCredentialsAndAccess(t *testing.T) {
	t.Parallel()

	cfg, err := config.Load(writeConfig(t))
	if err != nil {
		t.Fatal(err)
	}

	core, err := cfg.Device("sw-core")
	if err != nil {
		t.Fatal(err)
	}

	ups, err := cfg.Device("ups1")
	if err != nil {
		t.Fatal(err)
	}

	password, err := cfg.Password(core)
	if err != nil || password != "CommonPass1" || cfg.User(core) != "admin" {
		t.Fatalf("core credentials = %q/%q, %v; want the global ones", cfg.User(core), password, err)
	}

	password, err = cfg.Password(ups)
	if err != nil || password != "ups-secret" || cfg.User(ups) != "apc" {
		t.Fatalf("ups credentials = %q/%q, %v; want its own", cfg.User(ups), password, err)
	}

	if cfg.Access(core) != config.LevelWrite || cfg.Access(ups) != config.LevelNone ||
		cfg.Access(nil) != config.LevelRead {
		t.Fatalf("access = %v, %v, %v; want write, none and the global read",
			cfg.Access(core), cfg.Access(ups), cfg.Access(nil))
	}
}

const (
	clientsText = "global:\n  user: admin\n  mcp: {access: read, log: " + globalLog + "}\n" +
		"clients:\n  helpdesk: {access: admin, log: /var/log/helpdesk.log}\n  auditor: {}\n" +
		"devices:\n  sw-core: {address: 192.0.2.10, type: switch, mcp: {access: write}}\n" +
		"  sw-hidden: {address: 192.0.2.11, type: switch, mcp: {access: none}}\n"
	globalLog = "/var/log/calls.log"
)

// clientLevels are the levels of sw-core, sw-hidden and the network in the configuration of clientsText.
func clientLevels(t *testing.T, cfg *config.Config) string {
	t.Helper()

	var levels []config.Level

	for _, name := range []string{"sw-core", "sw-hidden"} {
		device, err := cfg.Device(name)
		if err != nil {
			t.Fatal(err)
		}

		levels = append(levels, cfg.Access(device))
	}

	return fmt.Sprint(append(levels, cfg.Access(nil)))
}

func TestClientReplacesTheLevelsAndTheLog(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		client, log, levels string
	}{
		{"", globalLog, "[write none read]"},
		{"helpdesk", "/var/log/helpdesk.log", "[admin admin admin]"},
		// A client without its own level or log keeps those of the file.
		{"auditor", globalLog, "[write none read]"},
	} {
		cfg, err := config.Parse([]byte(clientsText))
		if err == nil && test.client != "" {
			err = cfg.Select(test.client)
		}

		if err != nil {
			t.Fatal(err)
		}

		levels := clientLevels(t, cfg)
		if levels != test.levels || cfg.CallLog() != test.log || cfg.ClientName() != test.client {
			t.Errorf("client %q: levels %s, log %q, name %q; want %s and %q", test.client, levels, cfg.CallLog(),
				cfg.ClientName(), test.levels, test.log)
		}
	}
}

func TestUnknownClientHasNoAccess(t *testing.T) {
	t.Parallel()

	cfg, err := config.Parse([]byte(clientsText))
	if err != nil {
		t.Fatal(err)
	}

	// Refused and left with nothing: a server that reloads a file without its client revokes it.
	err = cfg.Select("intruder")
	if !errors.Is(err, config.ErrInvalid) || clientLevels(t, cfg) != "[none none none]" || cfg.CallLog() != globalLog {
		t.Fatalf("Select(intruder) = %v; levels %s, log %q", err, clientLevels(t, cfg), cfg.CallLog())
	}
}

func TestExpectedReadsPrefixesAndMACs(t *testing.T) {
	t.Parallel()

	cfg, err := config.Parse([]byte("global:\n  lan:\n    expected:\n      - description: radio\n" +
		"        macs: [00-00-5E-00-53-30]\n        ips: [192.0.2.130/26, 198.51.100.7, '2001:db8::1']\n"))
	if err != nil {
		t.Fatal(err)
	}

	entry := &cfg.Global.LAN.Expected[0]
	prefixes, prefixErr := entry.Prefixes()
	macs, macErr := entry.MACAddresses()

	if prefixErr != nil || macErr != nil ||
		fmt.Sprint(prefixes) != "[192.0.2.128/26 198.51.100.7/32 2001:db8::1/128]" ||
		fmt.Sprint(macs) != "[00:00:5e:00:53:30]" {
		t.Fatalf("expected = %v %v, %v %v", prefixes, prefixErr, macs, macErr)
	}
}

func TestLANServersAreAddressesOrPrefixes(t *testing.T) {
	t.Parallel()

	cfg, err := config.Parse([]byte("global:\n  lan:\n    dhcp_servers: [192.0.2.2]\n" +
		"    dns_servers: [192.0.2.3/31, 198.51.100.53, '2001:db8::53']\n    gateways: [192.0.2.1]\n" +
		"    prefixes: [192.0.2.0/24, '2001:db8:1::/48']\n"))
	if err != nil {
		t.Fatal(err)
	}

	lists, err := cfg.Global.LAN.Servers()
	if err != nil || fmt.Sprint(lists.DHCP.Prefixes) != "[192.0.2.2/32]" || !lists.DHCP.Set ||
		fmt.Sprint(lists.DNS.Prefixes) != "[192.0.2.2/31 198.51.100.53/32 2001:db8::53/128]" ||
		fmt.Sprint(lists.Gateways.Prefixes) != "[192.0.2.1/32]" ||
		fmt.Sprint(lists.Unset) != "[ipv6_routers dhcpv6_servers]" {
		t.Fatalf("servers = %+v, %v", lists, err)
	}

	// A prefix covers those inside it, not those that hold more than it.
	prefixes := &lists.Prefixes
	if !prefixes.Covers(netip.MustParsePrefix("2001:db8:1:5::/64")) ||
		prefixes.Covers(netip.MustParsePrefix("2001:db8::/32")) ||
		prefixes.Covers(netip.MustParsePrefix("2001:db8:2::/64")) ||
		!prefixes.Allows(netip.MustParseAddr("192.0.2.7"), "") {
		t.Errorf("prefixes = %+v", prefixes)
	}

	for _, text := range []string{
		"dhcp_servers: [dhcp.example.net]", "dns_servers: [dns.example.net]", "ipv6_routers: [192.0.2.1]",
		"gateways: ['2001:db8::1']", "gateways: [00:00:5e:00:53:01]", "prefixes: ['::ffff:192.0.2.0/120']",
		"dhcpv6_servers: ['fe80::1%eth0']", "ipv6_routers: [00:00:5e:00:53]", "scanners: ['2001:db8::1']",
		"scanners: [scanner.example.net]",
	} {
		_, err = config.Parse([]byte("global:\n  lan:\n    " + text + "\n"))
		if !errors.Is(err, config.ErrInvalid) {
			t.Errorf("%s: Parse() = %v; want ErrInvalid", text, err)
		}
	}
}

func TestLANExemptionsAndDHCPRanges(t *testing.T) {
	t.Parallel()

	cfg, err := config.Parse([]byte("global:\n  lan:\n" +
		"    change_exempt: [00-00-5E-00-53-10, 192.0.2.40/30, '2001:db8::7']\n" +
		"    dhcp_ranges: [192.0.2.100-192.0.2.149, 192.0.2.192/27, 192.0.2.250, 0.0.0.0/0]\n" +
		"    dhcp_exempt: [00:00:5e:00:53:11, 192.0.2.120]\n"))
	if err != nil {
		t.Fatal(err)
	}

	lan := &cfg.Global.LAN
	changes, changesErr := lan.ExemptChanges()
	dhcp, dhcpErr := lan.ExemptDHCP()
	ranges, rangesErr := lan.Ranges()

	if changesErr != nil || fmt.Sprint(changes.MACs) != "[00:00:5e:00:53:10]" ||
		fmt.Sprint(changes.Prefixes) != "[192.0.2.40/30 2001:db8::7/128]" ||
		dhcpErr != nil || fmt.Sprint(dhcp.MACs) != "[00:00:5e:00:53:11]" ||
		fmt.Sprint(dhcp.Prefixes) != "[192.0.2.120/32]" || rangesErr != nil {
		t.Fatalf("exemptions = %+v %v, %+v %v; ranges %v", changes, changesErr, dhcp, dhcpErr, rangesErr)
	}

	shown := make([]string, 0, len(ranges))
	for index := range ranges {
		shown = append(shown, ranges[index].String())
	}

	if strings.Join(shown, " ") != "192.0.2.100-192.0.2.149 192.0.2.192-192.0.2.223 192.0.2.250 "+
		"0.0.0.0-255.255.255.255" {
		t.Fatalf("ranges = %v", shown)
	}

	for addr, want := range map[string]bool{
		"192.0.2.99": false, "192.0.2.100": true, "192.0.2.149": true, "192.0.2.150": false, "2001:db8::1": false,
	} {
		if got := ranges[0].Contains(netip.MustParseAddr(addr)); got != want {
			t.Errorf("%s in %s = %t; want %t", addr, &ranges[0], got, want)
		}
	}

	for _, text := range []string{
		"dhcp_ranges: [192.0.2.149-192.0.2.100]", "dhcp_ranges: ['2001:db8::/64']", "dhcp_ranges: [pool]",
		"dhcp_ranges: [192.0.2.1-2001:db8::1]", "dhcp_exempt: ['2001:db8::1']", "change_exempt: [host.example.net]",
		"change_exempt: ['::ffff:192.0.2.1']", "known: [guest-network]",
	} {
		_, err = config.Parse([]byte("global:\n  lan:\n    " + text + "\n"))
		if !errors.Is(err, config.ErrInvalid) {
			t.Errorf("%s: Parse() = %v; want ErrInvalid", text, err)
		}
	}
}

func TestHistoryTakesAnAbsolutePathAndABoundedRetention(t *testing.T) {
	t.Parallel()

	cfg, err := config.Parse([]byte("global:\n  history:\n    path: /var/lib/netbrida/lan.db\n    retention: 720h\n"))
	if err != nil || cfg.Global.History.Kept() != 720*time.Hour || cfg.Global.History.Disabled {
		t.Fatalf("history = %+v, %v", cfg, err)
	}

	if kept := (&config.History{Path: "", Retention: 0, Disabled: false}).Kept(); kept != 365*24*time.Hour {
		t.Errorf("default retention = %s", kept)
	}

	for _, text := range []string{"path: history.db", "retention: 1h", "retention: 100000h", "keep: 1h"} {
		_, err = config.Parse([]byte("global:\n  history:\n    " + text + "\n"))
		if err == nil {
			t.Errorf("%s: Parse() accepted it", text)
		}
	}
}

func TestKnownHostsTakeMACAndIPAddresses(t *testing.T) {
	t.Parallel()

	cfg, err := config.Parse([]byte("global:\n  lan:\n    known: [00-00-5E-00-53-12, '2001:db8:1::/64']\n"))
	if err != nil {
		t.Fatal(err)
	}

	known, err := cfg.Global.LAN.KnownHosts()
	if err != nil || fmt.Sprint(known.MACs) != "[00:00:5e:00:53:12]" ||
		fmt.Sprint(known.Prefixes) != "[2001:db8:1::/64]" {
		t.Fatalf("known = %+v, %v", known, err)
	}
}

func TestIPv6ListsTakeMACAndIPv6Addresses(t *testing.T) {
	t.Parallel()

	cfg, err := config.Parse([]byte("global:\n  lan:\n    ipv6_routers: [00-00-5E-00-53-02, 'fe80::1', " +
		"'2001:db8::/48']\n    dhcpv6_servers: []\n"))
	if err != nil {
		t.Fatal(err)
	}

	lists, err := cfg.Global.LAN.Servers()
	if err != nil {
		t.Fatal(err)
	}

	routers, servers, dhcp := &lists.Routers, &lists.DHCPv6, &lists.DHCP
	if fmt.Sprint(routers.MACs, routers.Prefixes) != "[00:00:5e:00:53:02] [fe80::1/128 2001:db8::/48]" {
		t.Fatalf("routers = %+v", routers)
	}

	// An empty list allows none; a list that is not set checks nothing.
	if !servers.Set || servers.Allows(netip.MustParseAddr("fe80::1"), "00:00:5e:00:53:02") || dhcp.Set {
		t.Errorf("dhcpv6_servers = %+v, dhcp_servers = %+v", servers, dhcp)
	}

	if !routers.Allows(netip.MustParseAddr("fe80::2"), "00:00:5e:00:53:02") ||
		!routers.Allows(netip.MustParseAddr("2001:db8:0:1::1"), "") ||
		routers.Allows(netip.MustParseAddr("fe80::2"), "00:00:5e:00:53:03") {
		t.Errorf("routers = %+v", routers)
	}
}

func TestTaggedNeedsEveryTag(t *testing.T) {
	t.Parallel()

	cfg, err := config.Load(writeConfig(t))
	if err != nil {
		t.Fatal(err)
	}

	core, err := cfg.Device("sw-core")
	if err != nil {
		t.Fatal(err)
	}

	if !core.Tagged([]string{"core", "rack-1"}) || core.Tagged([]string{"core", "rack-2"}) || !core.Tagged(nil) {
		t.Fatalf("tags of sw-core = %q", core.Tags)
	}
}

func TestClosedOnLeavesOutTheOpenServicesOfTheDevice(t *testing.T) {
	t.Parallel()

	cfg, err := config.Parse([]byte("global:\n  user: a\n  closed_services: [telnet, http]\ndevices:\n" +
		"  ups: {address: 192.0.2.1, type: ups, open_services: [http]}\n"))
	if err != nil {
		t.Fatal(err)
	}

	ups, err := cfg.Device("ups")
	if err != nil {
		t.Fatal(err)
	}

	if closed := cfg.Global.ClosedOn(ups); !slices.Equal(closed, []string{config.ServiceTelnet}) ||
		len(cfg.Global.ClosedServices) != 2 {
		t.Fatalf("ClosedOn(ups) = %q of %q", closed, cfg.Global.ClosedServices)
	}
}

func TestCommunityOfADeviceReplacesTheGlobalOne(t *testing.T) {
	t.Parallel()

	file := filepath.Join(t.TempDir(), "own.community")

	err := os.WriteFile(file, []byte("fixture-own\n"), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	cfg, err := config.Parse([]byte("global: {user: admin, snmp: {community: fixture-ro}}\ndevices:\n" +
		"  sw-a: {address: 192.0.2.10, type: switch}\n" +
		"  sw-b: {address: 192.0.2.11, type: switch, snmp: {community_file: " + file + "}}\n"))
	if err != nil {
		t.Fatal(err)
	}

	for name, want := range map[string]string{"": "fixture-ro", "sw-a": "fixture-ro", "sw-b": "fixture-own"} {
		community, readErr := cfg.Community(cfg.Devices[name])
		if readErr != nil || community != want {
			t.Errorf("community of %q = %q, %v; want %q", name, community, readErr, want)
		}
	}

	if hidden := cfg.Masker().Mask("fixture-ro fixture-own"); hidden != "<COMMUNITY> <COMMUNITY>" {
		t.Errorf("masked = %q", hidden)
	}

	_, err = config.Parse([]byte("devices:\n  nas1: {address: 192.0.2.10, type: nas, family: qnap, " +
		"snmp: {community: fixture-own, community_file: " + file + "}}\n"))
	if !errors.Is(err, config.ErrInvalid) || strings.Contains(err.Error(), "fixture-own") {
		t.Errorf("both community and community_file = %v; want refused without quoting it", err)
	}
}

func TestLoadRefusesReadableFiles(t *testing.T) {
	t.Parallel()

	path := writeConfig(t)

	err := os.Chmod(path, 0o644) //nolint:gosec // The test needs a file others can read.
	if err != nil {
		t.Fatal(err)
	}

	_, err = config.Load(path)
	if !errors.Is(err, config.ErrInvalid) {
		t.Fatalf("Load() of a 0644 file error = %v; want ErrInvalid", err)
	}
}

func TestParseRejectsInvalidDefinitions(t *testing.T) {
	t.Parallel()

	//nolint:gosec // Fixtures with fake passwords exercise the validation.
	for name, text := range map[string]string{
		"unknown field":    "global:\n  usr: admin\n",
		"reserved name":    "devices:\n  mcp: {address: 192.0.2.1, type: switch, user: a}\n",
		"monitor name":     "devices:\n  monitor: {address: 192.0.2.1, type: switch, user: a}\n",
		"unknown type":     "devices:\n  sw: {address: 192.0.2.1, type: router, user: a}\n",
		"no address":       "devices:\n  sw: {type: switch, user: a}\n",
		"no user":          "devices:\n  sw: {address: 192.0.2.1, type: switch}\n",
		"two passwords":    "devices:\n  sw: {address: 192.0.2.1, type: switch, user: a, password: x, password_file: /y}\n",
		"bad access level": "global:\n  mcp: {access: root}\n",
		"relative mcp log": "global:\n  mcp: {access: read, log: calls.log}\n",
		"device mcp log":   "devices:\n  sw: {address: 192.0.2.1, type: switch, user: a, mcp: {log: /x}}\n",
		"bad eol":          "devices:\n  sw: {address: 192.0.2.1, type: switch, user: a, telnet: {eol: crcr}}\n",
		"bad SIP port":     "devices:\n  phone: {address: 192.0.2.1, type: phone, sip: {port: 65536}}\n",
		"bad SIP user":     "devices:\n  phone: {address: 192.0.2.1, type: phone, sip: {user: 'a@b'}}\n",
		"SIP user switch":  "devices:\n  sw: {address: 192.0.2.1, type: switch, user: a, sip: {user: '100'}}\n",
		"SIP port switch":  "devices:\n  sw: {address: 192.0.2.1, type: switch, user: a, sip: {port: 5062}}\n",
		"relative keys":    "devices:\n  sw: {address: 192.0.2.1, type: switch, user: a, ssh: {known_hosts: keys}}\n",
		"relative CA":      "devices:\n  sw: {address: 192.0.2.1, type: switch, user: a, tls: {ca_file: ca.pem}}\n",
		"CA and no verify": "devices:\n  sw: {address: 192.0.2.1, type: switch, user: a, " +
			"tls: {ca_file: /ca.pem, skip_verify: true}}\n",
		"bad tag":          "devices:\n  sw: {address: 192.0.2.1, type: switch, user: a, tags: [Rack 1]}\n",
		"bad management":   "global:\n  management: [gateway]\n",
		"two documents":    "global: {}\n---\nglobal: {}\n",
		"relative state":   "global:\n  state: state\n",
		"relative backups": "global:\n  backups: backups\n",
		"expected bare":    "global:\n  lan: {expected: [{description: vrrp, ips: [192.0.2.1]}]}\n",
		"expected MAC":     "global:\n  lan: {expected: [{macs: [00:00:5e:00:53], ips: [192.0.2.1]}]}\n",
		"expected mapped":  "global:\n  lan: {expected: [{macs: [00:00:5e:00:53:01], ips: ['::ffff:192.0.2.1']}]}\n",
		"expected name":    "global:\n  lan: {expected: [{macs: [00:00:5e:00:53:01], ips: [gateway]}]}\n",
		"uplink device": "global:\n  user: a\n  lan: {uplinks: [{switch: ups, port: '1'}]}\n" +
			"devices:\n  ups: {address: 192.0.2.1, type: ups}\n",
		"uplink port": "global:\n  user: a\n  lan: {uplinks: [{switch: sw}]}\n" +
			"devices:\n  sw: {address: 192.0.2.1, type: switch}\n",
		"shared port device": "global:\n  user: a\n  lan: {shared_ports: [{switch: ap, port: '1'}]}\n" +
			"devices:\n  sw: {address: 192.0.2.1, type: switch}\n",
		"negative port MACs": "global:\n  lan: {max_port_macs: -1}\n",
		"host port device": "global:\n  user: a\n  lan: {hosts: [{ip: 192.0.2.50, mac: '00:00:5e:00:53:01', " +
			"switch: ups, port: '1'}]}\ndevices:\n  ups: {address: 192.0.2.1, type: ups}\n",
		"STP root": "global:\n  user: a\n  lan: {stp_root: ups}\n" +
			"devices:\n  ups: {address: 192.0.2.1, type: ups}\n",
		"STP instance root": "global:\n  user: a\n  lan: {stp_instance_roots: {1: ups}}\n" +
			"devices:\n  ups: {address: 192.0.2.1, type: ups}\n",
		"STP instance":   "global:\n  lan: {stp_instance_roots: {4095: '00:00:5e:00:53:01'}}\n",
		"closed service": "global:\n  closed_services: [ssh]\n",
		"open service": "global:\n  user: a\ndevices:\n  sw: {address: 192.0.2.1, type: switch, " +
			"open_services: [ftp]}\n",
		"client name":          "clients:\n  Help Desk: {access: read}\n",
		"client empty":         "clients:\n  helpdesk:\n",
		"client access level":  "clients:\n  helpdesk: {access: root}\n",
		"client relative log":  "clients:\n  helpdesk: {access: read, log: calls.log}\n",
		"client unknown field": "clients:\n  helpdesk: {level: read}\n",
	} {
		_, err := config.Parse([]byte(text))
		if err == nil {
			t.Errorf("%s: Parse() accepted %q", name, text)
		}
	}
}

func TestSetDevicePasswordFileKeepsComments(t *testing.T) {
	t.Parallel()

	path := writeConfig(t)

	err := config.SetDevicePasswordFile(path, "ups1", "/root/new.pass")
	if err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(path) //nolint:gosec // The file was created under t.TempDir.
	if err != nil {
		t.Fatal(err)
	}

	text := string(data)
	if strings.Contains(text, "ups-secret") || !strings.Contains(text, "password_file: /root/new.pass") ||
		!strings.Contains(text, "# The core switch.") || !strings.Contains(text, "and the uplink to the building\n") ||
		!strings.Contains(text, "Core switch of the first rack, which joins the servers, the storage and") {
		t.Fatalf("updated configuration:\n%s", text)
	}

	backups, err := filepath.Glob(path + ".2*")
	if err != nil || len(backups) != 1 {
		t.Fatalf("backups = %v, %v; want one copy of the previous file", backups, err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}

	if info.Mode().Perm() != 0o600 {
		t.Fatalf("mode after update = %v; want 0600", info.Mode())
	}

	err = config.SetDevicePasswordFile(path, "missing", "/root/new.pass")
	if !errors.Is(err, config.ErrInvalid) {
		t.Fatalf("SetDevicePasswordFile(missing) error = %v; want ErrInvalid", err)
	}
}

func TestLevelsKeepTheirOrderAndNames(t *testing.T) {
	t.Parallel()

	// Each level includes the ones before it: backup sits between reading and changing the device.
	for index, name := range []string{"none", "read", "backup", "write", "admin"} {
		level, err := config.ParseLevel(name)
		if err != nil || level.String() != name || int(level) != index {
			t.Fatalf("ParseLevel(%q) = %v (%d), %v; want position %d", name, level, int(level), err, index)
		}
	}

	_, err := config.ParseLevel("copy")
	if !errors.Is(err, config.ErrInvalid) {
		t.Fatalf("ParseLevel(copy) error = %v; want ErrInvalid", err)
	}
}

// Password runs on several devices record their files at once, as parallel MCP calls or CLI runs do: each
// update reads and rewrites the whole file, and none may drop another's.
func TestSetDevicePasswordFileKeepsConcurrentUpdates(t *testing.T) {
	t.Parallel()

	const devices, rounds = 8, 10

	for range rounds {
		dir := t.TempDir()
		path := filepath.Join(dir, "netbrida.yaml")
		lines := make([]string, 0, 1+devices)
		lines = append(lines, "global:\n  user: admin\n  password: Old12345\ndevices:\n")

		for index := range devices {
			lines = append(lines, fmt.Sprintf("  sw%d:\n    address: 192.0.2.%d\n    type: switch\n", index, index+1))
		}

		err := os.WriteFile(path, []byte(strings.Join(lines, "")), 0o600)
		if err != nil {
			t.Fatal(err)
		}

		var group sync.WaitGroup

		for index := range devices {
			group.Go(func() {
				updateErr := config.SetDevicePasswordFile(path, fmt.Sprintf("sw%d", index), filepath.Join(dir, "new"))
				if updateErr != nil {
					t.Error(updateErr)
				}
			})
		}

		group.Wait()

		data, err := os.ReadFile(path) //nolint:gosec // The file was created under t.TempDir.
		if err != nil {
			t.Fatal(err)
		}

		if got := strings.Count(string(data), "password_file:"); got != devices {
			t.Fatalf("%d of %d concurrent updates kept:\n%s", got, devices, data)
		}
	}
}

// The configuration may be a link to a file other tools manage: the file is updated and the link stays.
func TestSetDevicePasswordFileFollowsALink(t *testing.T) {
	t.Parallel()

	path := writeConfig(t)
	link := filepath.Join(t.TempDir(), "netbrida.yaml")

	err := os.Symlink(path, link)
	if err != nil {
		t.Fatal(err)
	}

	err = config.SetDevicePasswordFile(link, "ups1", "/root/new.pass")
	if err != nil {
		t.Fatal(err)
	}

	info, err := os.Lstat(link)
	if err != nil || info.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("the link became %v, %v", info, err)
	}

	data, err := os.ReadFile(path) //nolint:gosec // The file was created under t.TempDir.
	if err != nil || !strings.Contains(string(data), "password_file: /root/new.pass") {
		t.Fatalf("the file behind the link = %v:\n%s", err, data)
	}
}

// Devices may take their settings from another with a YAML merge key: the password of one is still its own.
func TestSetDevicePasswordFileKeepsWhatOthersMerge(t *testing.T) {
	t.Parallel()

	for _, password := range []string{"password: Secret123", "password_file: /root/old.pass"} {
		for _, changed := range []string{"sw1", "sw2", "sw3"} {
			t.Run(changed+" "+password, func(t *testing.T) {
				t.Parallel()
				checkMergedPassword(t, password, changed)
			})
		}
	}
}

// checkMergedPassword changes the password of one of three devices, each with the settings of the one before.
func checkMergedPassword(t *testing.T, password, changed string) {
	t.Helper()

	const next = "/root/new.pass"

	path := filepath.Join(t.TempDir(), "netbrida.yaml")
	text := "devices:\n  sw1: &first\n    address: 192.0.2.1\n    type: switch\n    user: admin\n    " + password +
		"\n  sw2: &second\n    <<: *first\n    address: 192.0.2.2\n  sw3:\n    <<: [*second]\n    address: 192.0.2.3\n"

	err := os.WriteFile(path, []byte(text), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	before, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}

	err = config.SetDevicePasswordFile(path, changed, next)
	if err != nil {
		t.Fatal(err)
	}

	after, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}

	for name, device := range before.Devices {
		want := device.Credentials
		if name == changed {
			want.Password, want.PasswordFile = "", next
		}

		got, found := after.Devices[name]
		if !found || got == nil || got.Credentials != want {
			t.Errorf("%s logs in with %+v; want %+v", name, got, want)
		}
	}
}

// Devices may share a password with a YAML anchor: the one whose password changes stops sharing it.
func TestSetDevicePasswordFileKeepsWhatOthersShare(t *testing.T) {
	t.Parallel()

	const (
		device = "    address: 192.0.2.1\n    type: switch\n    family: dlink-dgs1210\n    user: admin\n"
		next   = "/root/new.pass"
		one    = "sw1"
		two    = "sw2"
	)

	for _, test := range []struct{ changed, other, first, second string }{
		{one, two, "password_file: &shared /root/old.pass", "password_file: *shared"},
		{two, one, "password_file: &shared /root/old.pass", "password_file: *shared"},
		{one, two, "password: &shared Secret123", "password: *shared"},
		{two, one, "password: &shared Secret123", "password: *shared"},
	} {
		path := filepath.Join(t.TempDir(), "netbrida.yaml")
		text := "devices:\n  sw1:\n" + device + "    " + test.first + "\n  sw2:\n" + device + "    " + test.second + "\n"

		err := os.WriteFile(path, []byte(text), 0o600)
		if err != nil {
			t.Fatal(err)
		}

		err = config.SetDevicePasswordFile(path, test.changed, next)
		if err != nil {
			t.Fatalf("%s with %s: %v", test.changed, test.first, err)
		}

		cfg, err := config.Load(path)
		if err != nil {
			t.Fatal(err)
		}

		changed, other := cfg.Devices[test.changed], cfg.Devices[test.other]
		if changed == nil || other == nil || changed.Credentials.PasswordFile != next ||
			other.Credentials.PasswordFile == next {
			t.Errorf("%s with %s: the devices are %+v and %+v", test.changed, test.first, changed, other)
		}
	}
}
