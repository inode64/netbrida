package network

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
)

const resolveHostname = "workstation"

func TestResolveDHCPNamesAndExpressions(t *testing.T) {
	t.Parallel()

	old := "192.0.2.51|00:00:5e:00:53:01|old;{host}"
	current := "192.0.2.51|00:00:5e:00:53:02|new-host"

	for _, test := range []struct {
		field string
		value string
		want  []string
	}{
		{paramName, "NEW-HOST", []string{current}},
		{paramName, "old;{host}", []string{old}},
		{paramName, "new", nil},
		{paramName, "new.*", nil},
		{"ip", resolveIP, []string{old, current}},
		{paramMAC, "00-00-5E-00-53-02", []string{current}},
		{paramRegex, "(?i)^NEW-HOST$", []string{current}},
		{paramRegex, "NEW-HOST", nil},
		{paramRegex, `^192\.0\.2\.51$`, []string{old, current}},
		{paramRegex, "^00:00:5e:00:53:0[12]$", []string{old, current}},
		{paramRegex, "hos", []string{old, current}},
		{paramRegex, "^$", nil},
	} {
		t.Run(test.field+"/"+test.value, func(t *testing.T) {
			t.Parallel()

			resolver, cfg := resolverFixture(t)
			resolver.network.arp = writeLeaseFixture(t, "arp", "")
			cfg.Global.DHCP = config.DHCP{
				Type: config.DHCPISC, DB: writeLeaseFixture(t, "dhcpd.leases", iscLeaseFixture),
			}
			data, err := runResolver(t, resolver, cfg, map[string]any{
				test.field: test.value, paramLocalOnly: true, paramJSON: true,
			})
			report := decodeResolved(t, data, err)

			found := make([]string, 0, len(report.Matches))
			for _, match := range report.Matches {
				found = append(found, match.IP+"|"+match.MAC+"|"+match.Hostname)
				if !match.Historical || match.Source != "dhcp:isc-dhcpd" {
					t.Errorf("lost DHCP source or historical status: %+v", match)
				}
			}

			slices.Sort(found)

			if !slices.Equal(found, test.want) {
				t.Fatalf("associations = %v; want %v", found, test.want)
			}
		})
	}
}

func TestResolveNameFromDnsmasqAndSavedHistory(t *testing.T) {
	t.Parallel()

	resolver, cfg := resolverFixture(t)
	cfg.Global.DHCP = config.DHCP{
		Type: config.DHCPDnsmasq,
		DB:   writeLeaseFixture(t, "dnsmasq.leases", "0 00:00:5e:00:53:02 192.0.2.51 workstation *\n"),
	}
	args := map[string]any{paramName: "WORKSTATION", paramLocalOnly: true, paramJSON: true}
	data, err := runResolver(t, resolver, cfg, args)
	report := decodeResolved(t, data, err)

	if len(report.Matches) != 1 || report.Matches[0].IP != resolveIP ||
		report.Matches[0].MAC != resolveMAC || report.Matches[0].Historical || report.Matches[0].Latest {
		t.Fatalf("dnsmasq name lookup: %+v", report)
	}

	err = os.Remove(cfg.Global.DHCP.DB)
	if err != nil {
		t.Fatal(err)
	}

	resolver.now = func() time.Time { return resolveTestTime().Add(time.Hour) }
	data, err = runResolver(t, resolver, cfg, args)

	report = decodeResolved(t, data, err)
	if len(report.Matches) != 1 || report.Matches[0].Hostname != resolveHostname ||
		!report.Matches[0].Historical || !report.Matches[0].ObservedAt.Equal(resolveTestTime()) {
		t.Fatalf("name history was lost or refreshed: %+v", report)
	}

	args[paramDHCPType] = config.DHCPNone
	data, err = runResolver(t, resolver, cfg, args)

	report = decodeResolved(t, data, err)
	if len(report.Matches) != 0 {
		t.Fatalf("name lookup bypassed DHCP exclusion: %+v", report)
	}
}

func TestResolveRegexIncludesSelectedSwitchAndLinuxSources(t *testing.T) {
	t.Parallel()

	resolver, cfg := resolverFixture(t)
	resolver.run = func(_ context.Context, args ...string) ([]byte, error) {
		if args[0] == linuxNeighCommand {
			return []byte(linuxNeighborsFixture), nil
		}

		return []byte("[]"), nil
	}
	args := map[string]any{paramRegex: "^2001:db8::1$", paramDevices: []string{resolveSwitchB}, paramJSON: true}
	data, err := runResolver(t, resolver, cfg, args)

	report := decodeResolved(t, data, err)
	if len(report.Matches) != 2 || report.Matches[0].Source != linuxNeighbor ||
		report.Matches[1].Source != resolveSwitchB {
		t.Fatalf("regex lost selected SNMP or Linux addresses: %+v", report)
	}

	delete(args, paramDevices)
	args[paramLocalOnly] = true
	data, err = runResolver(t, resolver, cfg, args)

	report = decodeResolved(t, data, err)
	if len(report.Matches) != 1 || report.Matches[0].Source != linuxNeighbor {
		t.Fatalf("regex bypassed local-only through history: %+v", report)
	}
}

func TestResolveInvalidSelectorsFailBeforeReadingSources(t *testing.T) {
	t.Parallel()

	resolver, cfg := resolverFixture(t)

	resolver.run = func(context.Context, ...string) ([]byte, error) {
		t.Error("invalid query ran a Linux command")

		return []byte("[]"), nil
	}
	for _, args := range []map[string]any{
		{paramName: ""},
		{paramName: " \t"},
		{paramRegex: ""},
		{paramRegex: "["},
		{paramRegex: "(?=name)"},
		{paramRegex: "pattern", paramName: resolveHostname},
		{paramName: resolveHostname, "ip": resolveIP},
		{paramName: resolveHostname, paramMAC: resolveMAC},
		{paramRegex: ".*", "ip": resolveIP},
		{paramRegex: ".*", paramMAC: resolveMAC},
		{paramName: resolveHostname, "ip": ""},
	} {
		_, err := runResolver(t, resolver, cfg, args)
		if !errors.Is(err, action.ErrArguments) {
			t.Errorf("query %v: %v; want ErrArguments", args, err)
		}
	}

	_, err := os.Stat(filepath.Join(cfg.Global.State, resolveHistoryFile))
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("invalid queries touched address history: %v", err)
	}
}

func TestResolveNameKeepsConflictsAndRoutesOnlyMatchingIPs(t *testing.T) {
	t.Parallel()

	resolver, cfg := resolverFixture(t)
	resolver.network.arp = writeLeaseFixture(t, "arp", "")
	leases := strings.ReplaceAll(iscLeaseFixture, "old;{host}", "new-host")
	cfg.Global.DHCP = config.DHCP{Type: config.DHCPISC, DB: writeLeaseFixture(t, "dhcpd.leases", leases)}
	resolver.run = func(_ context.Context, args ...string) ([]byte, error) {
		if args[0] == "route" && strings.Join(args, " ") != "route get "+resolveIP {
			t.Errorf("queried a route outside the matching addresses: %v", args)
		}

		return []byte("[]"), nil
	}
	data, err := runResolver(t, resolver, cfg, map[string]any{
		paramName: "new-host", paramLocalOnly: true, paramJSON: true,
	})

	report := decodeResolved(t, data, err)
	if len(report.Matches) != 2 || !report.Matches[0].Latest || report.Matches[1].Latest ||
		report.Matches[0].MAC == report.Matches[1].MAC {
		t.Fatalf("name lookup hid a conflict or marked an older IP association latest: %+v", report)
	}
}
