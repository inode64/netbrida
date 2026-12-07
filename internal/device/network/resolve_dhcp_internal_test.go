package network

import (
	"context"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/leases"
)

const iscLeaseFixture = `# A journal, not one row per address.
server-duid "\000\001\000";
lease 192.0.2.51 {
 starts 5 2026/01/02 10:00:00;
 cltt 5 2026/01/02 10:30:00;
 ends never;
 binding state active;
 hardware ethernet 00:00:5e:00:53:01;
 client-hostname "old;{host}";
 on expiry { if known { log("nested;}"); } }
}
lease 192.0.2.51 {
 starts 5 2026/01/02 11:30:00;
 cltt 5 2026/01/02 11:00:00;
 ends 5 2026/01/02 11:45:00;
 binding state active;
 next binding state free;
 hardware ethernet 00:00:5e:00:53:02;
 client-hostname "new-host";
}
lease 192.0.2.61 {
 starts epoch 1767351600; # 2026-01-02T11:00:00Z
 ends never;
 binding state active;
 hardware ethernet 00:00:5e:00:53:03;
}
lease 192.0.2.61 { binding state free; }
`

func resolveTestTime() time.Time { return time.Date(2026, time.January, 2, 12, 0, 0, 0, time.UTC) }

func TestISCLeaseJournalAndTransactionDates(t *testing.T) {
	t.Parallel()

	entries, err := leases.Parse([]byte(iscLeaseFixture), config.DHCPISC, resolveTestTime())
	if err != nil || len(entries) != 3 {
		t.Fatalf("ISC leases: %+v, %v", entries, err)
	}

	if entries[0].Status != leases.Superseded || entries[0].Hostname != "old;{host}" ||
		entries[1].Status != leases.Expired || entries[1].MAC != resolveMAC ||
		entries[1].LastSeen.Hour() != 11 || entries[1].LastSeen.Minute() != 0 ||
		entries[2].Status != leases.Superseded || !entries[2].Expires.IsZero() {
		t.Fatalf("journal order, dates or tombstone not respected: %+v", entries)
	}

	if entries[2].LastSeen.Unix() != 1767351600 {
		t.Errorf("ISC epoch was not read: %s", entries[2].LastSeen)
	}
}

func TestDHCPRejectsMalformedDatabases(t *testing.T) {
	t.Parallel()

	for _, data := range []string{
		"lease 192.0.2.51 { hardware ethernet 00:00:5e:00:53:02;",
		"lease invalid { }", "lease 192.0.2.51 { ends not-a-date; }",
		"lease 192.0.2.51 { ends epoch nope; }", "lease 192.0.2.51 { client-hostname \"unfinished; }",
	} {
		_, err := leases.Parse([]byte(data), config.DHCPISC, resolveTestTime())
		if err == nil {
			t.Errorf("accepted malformed ISC input %q", data)
		}
	}

	for _, data := range []string{"bad fields", "nope 00:00:5e:00:53:02 192.0.2.51 name *"} {
		_, err := leases.Parse([]byte(data), config.DHCPDnsmasq, resolveTestTime())
		if err == nil {
			t.Errorf("accepted malformed dnsmasq input %q", data)
		}
	}
}

func TestDnsmasqExpiryInfiniteAndIPv6DUID(t *testing.T) {
	t.Parallel()

	data := `0 01-00:00:5e:00:53:02 192.0.2.51 permanent *
1767351600 00:00:5e:00:53:03 192.0.2.61 old *
1893456000 00:00:5e:00:53:04 192.0.2.62 * *
duid 00:01:00:01:00:00:00:00:00:00:00:00:00:00
1893456000 12345 2001:db8::1 name 00:01:00:01:00:00:00:00:00:00:00:00:00:00
`

	entries, err := leases.Parse([]byte(data), config.DHCPDnsmasq, resolveTestTime())
	if err != nil || len(entries) != 3 {
		t.Fatalf("dnsmasq leases: %+v, %v", entries, err)
	}

	if entries[0].Status != leases.Active || !entries[0].Expires.IsZero() || entries[0].MAC != resolveMAC ||
		entries[1].Status != leases.Expired || entries[2].Status != leases.Active || entries[2].Hostname != "" ||
		!entries[0].LastSeen.IsZero() {
		t.Fatalf("dnsmasq dates or unknown transaction time misrepresented: %+v", entries)
	}
}

func resolverFixture(t *testing.T) (*resolveFunctions, *config.Config) {
	t.Helper()

	network, cfg := resolveFixture(t)

	return &resolveFunctions{network: network, run: func(context.Context, ...string) ([]byte, error) {
		return []byte("[]"), nil
	}, now: resolveTestTime, leaseFiles: nil}, cfg
}

func decodeResolved(t *testing.T, data string, err error) resolveReport {
	t.Helper()

	if err != nil {
		t.Fatalf("resolve: %v\n%s", err, data)
	}

	var report resolveReport

	err = json.Unmarshal([]byte(data), &report)
	if err != nil {
		t.Fatalf("decode resolve: %v\n%s", err, data)
	}

	return report
}

func writeLeaseFixture(t *testing.T, name, data string) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), name)

	err := os.WriteFile(path, []byte(data), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	return path
}

func TestResolveSelectsDHCPAndKeepsExpiredAssociations(t *testing.T) {
	t.Parallel()

	resolver, cfg := resolverFixture(t)
	path := writeLeaseFixture(t, "dhcpd.leases", iscLeaseFixture)
	cfg.Global.DHCP = config.DHCP{Type: config.DHCPISC, DB: path}
	args := map[string]any{"ip": resolveIP, paramLocalOnly: true, paramJSON: true}
	data, err := runResolver(t, resolver, cfg, args)

	report := decodeResolved(t, data, err)
	if len(report.Matches) != 2 || len(report.DHCP) != 1 || len(report.Notes) != 0 ||
		report.Matches[0].MAC != resolveMAC || !report.Matches[0].Historical || !report.Matches[0].Latest {
		t.Fatalf("expired association lookup: %+v", report)
	}

	args[paramMAC] = resolveFragment
	delete(args, "ip")
	data, err = runResolver(t, resolver, cfg, args)

	report = decodeResolved(t, data, err)
	if len(report.Matches) != 1 || report.Matches[0].IP != resolveIP {
		t.Fatalf("DHCP reverse lookup: %+v", report)
	}

	args[paramDHCPType] = config.DHCPNone
	data, err = runResolver(t, resolver, cfg, args)

	report = decodeResolved(t, data, err)
	if len(report.Matches) != 0 || len(report.DHCP) != 0 {
		t.Fatalf("DHCP none read a configured database or its history: %+v", report)
	}
}

func TestResolveDHCPAutoOverridesAndReadFailures(t *testing.T) {
	t.Parallel()

	resolver, cfg := resolverFixture(t)
	path := writeLeaseFixture(t, "dnsmasq.leases", "0 00:00:5e:00:53:02 192.0.2.51 host *\n")
	resolver.leaseFiles = []config.DHCP{
		{Type: config.DHCPISC, DB: filepath.Join(t.TempDir(), "absent")},
		{Type: config.DHCPDnsmasq, DB: path},
	}
	args := map[string]any{"ip": resolveIP, paramLocalOnly: true, paramJSON: true}
	data, err := runResolver(t, resolver, cfg, args)

	report := decodeResolved(t, data, err)
	if len(report.Matches) != 1 || len(report.DHCP) != 1 || len(report.Notes) != 0 {
		t.Fatalf("automatic DHCP discovery: %+v", report)
	}

	cfg.Global.DHCP = config.DHCP{Type: config.DHCPISC, DB: "/missing/dhcpd.leases"}
	args[paramDHCPType], args[paramDHCPDB] = config.DHCPDnsmasq, path
	data, err = runResolver(t, resolver, cfg, args)

	report = decodeResolved(t, data, err)
	if len(report.Matches) != 1 || report.DHCP[0].Type != config.DHCPDnsmasq {
		t.Fatalf("explicit DHCP override: %+v", report)
	}

	args[paramDHCPDB] = t.TempDir()
	data, err = runResolver(t, resolver, cfg, args)

	report = decodeResolved(t, data, err)
	if !slices.ContainsFunc(report.Notes, func(note string) bool { return strings.Contains(note, "regular file") }) {
		t.Fatalf("invalid database was not reported: %+v", report)
	}
}

func TestResolveRejectsInvalidDHCPArguments(t *testing.T) {
	t.Parallel()

	resolver, cfg := resolverFixture(t)

	for _, selection := range []map[string]any{
		{paramDHCPType: "unsupported"},
		{paramDHCPDB: "/tmp/leases"},
		{paramDHCPType: config.DHCPNone, paramDHCPDB: "/tmp/leases"},
		{paramDHCPType: config.DHCPISC, paramDHCPDB: "relative"},
	} {
		selection["ip"], selection[paramJSON] = resolveIP, true

		_, err := runResolver(t, resolver, cfg, selection)
		if !errors.Is(err, action.ErrArguments) {
			t.Errorf("DHCP %v: %v", selection, err)
		}
	}
}
