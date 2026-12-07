package network

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/hostlookup"
	"github.com/inode64/netbrida/internal/hostlookup/dnsfake"
)

const (
	workstationName = "workstation.example.test"
	workstationPTR  = "51.2.0.192.in-addr.arpa"
)

func TestResolveDNSForwardPTRAndRegex(t *testing.T) {
	t.Parallel()

	server := dnsfake.Serve(t, map[string][]string{
		workstationName: {resolveIP},
		workstationPTR:  {workstationName},
	})
	for _, query := range []map[string]any{
		{paramName: workstationName},
		{"ip": workstationName},
		{paramMAC: resolveMAC},
		{paramRegex: `^workstation\.example\.test$`},
	} {
		resolver, cfg := resolverFixture(t)
		cfg.Global.DNS = config.DNS{Servers: []string{server}, Timeout: time.Second, Disabled: false}
		cfg.Global.DHCP.Type = config.DHCPNone
		query[paramJSON] = true
		out, err := runResolver(t, resolver, cfg, query)

		report := decodeResolved(t, out, err)
		if len(report.Matches) == 0 || len(report.DNS[resolveIP]) != 1 ||
			report.DNS[resolveIP][0] != workstationName {
			t.Fatalf("DNS query %v: %s", query, out)
		}

		for _, match := range report.Matches {
			if match.IP != resolveIP && query[paramMAC] == nil {
				t.Fatalf("unrelated match: %+v", match)
			}
		}
	}
}

func TestWakeUsesDHCPMACWithoutARPCache(t *testing.T) {
	t.Parallel()
	wake, cfg, packets := wakeFixture(t)
	wake.network.arp = writeLeaseFixture(t, "arp", "IP address HW type Flags HW address Mask Device\n")
	path := writeLeaseFixture(t, "dnsmasq.leases", "1 "+resolveMAC+" "+resolveIP+" sleeping-pc *\n")
	cfg.Global.DHCP = config.DHCP{Type: config.DHCPDnsmasq, DB: path}
	args := map[string]any{"ip": "SLEEPING-PC", paramLocalOnly: true, paramJSON: true}

	out, err := runWake(t, wake, cfg, args, config.LevelWrite)
	if err != nil || len(*packets) != 1 || !strings.Contains(out, resolveMAC) || !strings.Contains(out, resolveIP) {
		t.Fatalf("wake from expired DHCP assignment: %s, %v", out, err)
	}

	cfg.Global.DHCP.DB = writeLeaseFixture(t, "dnsmasq.leases",
		"0 "+resolveMAC+" "+resolveIP+" sleeping-pc *\n0 00:00:5e:00:53:55 192.0.2.55 sleeping-pc *\n")

	_, err = runWake(t, wake, cfg, args, config.LevelWrite)
	if !errors.Is(err, hostlookup.ErrAmbiguous) || len(*packets) != 1 {
		t.Fatalf("ambiguous DHCP sent a packet: %v", err)
	}
}

func TestResolveShowsAllDNSServersAlongsideDHCP(t *testing.T) {
	t.Parallel()

	const alternateIP = "192.0.2.77"

	first := dnsfake.Serve(t, map[string][]string{
		workstationName: {resolveIP}, workstationPTR: {workstationName},
	})
	second := dnsfake.Serve(t, map[string][]string{
		workstationName: {alternateIP}, workstationPTR: {"second.example.test"},
	})
	empty := dnsfake.Serve(t, nil)
	resolver, cfg := resolverFixture(t)
	cfg.Global.DNS = config.DNS{Servers: []string{first, second, empty}, Timeout: time.Second, Disabled: false}

	cfg.Global.DHCP = config.DHCP{
		Type: config.DHCPDnsmasq,
		DB:   writeLeaseFixture(t, "dnsmasq.leases", "0 "+resolveMAC+" "+resolveIP+" "+workstationName+" *\n"),
	}
	for _, selector := range []string{paramName, "ip"} {
		out, err := runResolver(t, resolver, cfg, map[string]any{
			selector: workstationName, paramLocalOnly: true, paramJSON: true,
		})

		report := decodeResolved(t, out, err)
		if !slices.ContainsFunc(report.Matches, func(entry resolvedAddress) bool { return entry.IP == alternateIP }) ||
			!slices.Equal(report.DNS[resolveIP], []string{"second.example.test", workstationName}) {
			t.Fatalf("DNS answers hidden by DHCP or another resolver: %s", out)
		}

		forward := slices.DeleteFunc(slices.Clone(report.DNSResponses), func(response hostlookup.DNSResponse) bool {
			return response.Type != "A/AAAA"
		})

		if len(forward) != 3 || forward[0].Server != first || forward[1].Server != second ||
			forward[2].Server != empty || forward[2].Error == "" {
			t.Fatalf("missing per-server DNS results: %+v", forward)
		}
	}

	out, err := runResolver(t, resolver, cfg, map[string]any{paramName: workstationName, paramLocalOnly: true})
	if err != nil {
		t.Fatal(err)
	}

	for _, marker := range []string{"server=" + first, "server=" + second, "server=" + empty, "answers=" + alternateIP} {
		if !strings.Contains(out, marker) {
			t.Fatalf("text DNS provenance missing %q: %s", marker, out)
		}
	}
}

func TestResolveIPNamesKeepLocalResultsAndAllowNoMatch(t *testing.T) {
	t.Parallel()
	resolver, cfg := resolverFixture(t)

	cfg.Global.DHCP = config.DHCP{
		Type: config.DHCPDnsmasq,
		DB:   writeLeaseFixture(t, "dnsmasq.leases", "0 "+resolveMAC+" "+resolveIP+" workstation *\n"),
	}
	for _, name := range []string{"WORKSTATION.", "missing"} {
		out, err := runResolver(t, resolver, cfg, map[string]any{"ip": name, paramLocalOnly: true, paramJSON: true})

		report := decodeResolved(t, out, err)
		if (len(report.Matches) > 0) != (name == "WORKSTATION.") {
			t.Fatalf("diagnostic name %s: %s", name, out)
		}
	}
}
