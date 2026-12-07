package hostlookup_test

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"reflect"
	"slices"
	"testing"
	"time"

	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/hostlookup"
	"github.com/inode64/netbrida/internal/hostlookup/dnsfake"
)

const dnsSource = "dns"

func TestDNSCollectsEveryServerAndPreservesAttribution(t *testing.T) {
	t.Parallel()
	first := dnsfake.Serve(t, map[string][]string{
		printerName: {printerIP}, printerPTR: {printerName},
	})

	const alternateName = "alternate.example.test"

	second := dnsfake.Serve(t, map[string][]string{
		printerName: {printerIP, "192.0.2.45", printerIPv6},
		printerPTR:  {printerName, alternateName},
	})
	cfg := settings(t, "")
	cfg.Global.DNS = config.DNS{Servers: []string{first, second}, Timeout: time.Second, Disabled: false}
	addresses, responses, err := hostlookup.Addresses(t.Context(), cfg.Global.DNS, printerName)

	want := []netip.Addr{
		netip.MustParseAddr(printerIP),
		netip.MustParseAddr("192.0.2.45"),
		netip.MustParseAddr(printerIPv6),
	}
	if err != nil || !slices.Equal(addresses, want) || len(responses) != 2 {
		t.Fatalf("all DNS addresses: %v, %+v, %v", addresses, responses, err)
	}

	wantResponses := []hostlookup.DNSResponse{
		{Server: first, Source: dnsSource, Query: printerName, Type: "A/AAAA", Answers: []string{printerIP}, Error: ""},
		{
			Server: second, Source: dnsSource, Query: printerName, Type: "A/AAAA",
			Answers: []string{printerIP, "192.0.2.45", printerIPv6}, Error: "",
		},
	}
	if !reflect.DeepEqual(responses, wantResponses) {
		t.Fatalf("forward provenance: %+v; want %+v", responses, wantResponses)
	}

	names, responses, err := hostlookup.Names(t.Context(), cfg.Global.DNS, printerIP)
	if err != nil || !slices.Equal(names, []string{alternateName, printerName}) {
		t.Fatalf("PTR names: %v, %v", names, err)
	}

	wantResponses = []hostlookup.DNSResponse{
		{Server: first, Source: dnsSource, Query: printerIP, Type: "PTR", Answers: []string{printerName}, Error: ""},
		{
			Server:  second,
			Source:  "dns",
			Query:   printerIP,
			Type:    "PTR",
			Answers: []string{alternateName, printerName},
			Error:   "",
		},
	}
	if !reflect.DeepEqual(responses, wantResponses) {
		t.Fatalf("PTR provenance: %+v; want %+v", responses, wantResponses)
	}

	_, err = hostlookup.Lookup(t.Context(), cfg, printerName)
	if !errors.Is(err, hostlookup.ErrAmbiguous) {
		t.Fatalf("conflicting DNS servers selected a destination: %v", err)
	}
}

func TestDNSKeepsSuccessAndLaterFailure(t *testing.T) {
	t.Parallel()

	var listen net.ListenConfig

	unanswered, err := listen.ListenPacket(t.Context(), "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = unanswered.Close() }) //nolint:errcheck // Test cleanup.
	first := dnsfake.Serve(t, map[string][]string{printerName: {printerIP}})
	settings := config.DNS{
		Servers: []string{first, unanswered.LocalAddr().String()}, Timeout: time.Second / 20, Disabled: false,
	}

	addresses, responses, err := hostlookup.Addresses(t.Context(), settings, printerName)
	if err != nil || len(addresses) != 1 || len(responses) != 2 || responses[0].Error != "" ||
		responses[1].Server != settings.Servers[1] || responses[1].Error == "" {
		t.Fatalf("later DNS failure hidden: %v, %+v, %v", addresses, responses, err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	_, _, err = hostlookup.Addresses(ctx, settings, printerName)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled DNS: %v", err)
	}
}

func TestLocalAnswersAreNotAttributedToDNSServers(t *testing.T) {
	t.Parallel()
	server := dnsfake.Serve(t, nil)
	settings := config.DNS{Servers: []string{server}, Timeout: time.Second, Disabled: false}

	addresses, responses, err := hostlookup.Addresses(t.Context(), settings, printerIP)
	if err != nil || len(addresses) != 1 || len(responses) != 1 ||
		responses[0].Server != "" || responses[0].Source != "local" {
		t.Fatalf("local data attributed to DNS: %v, %+v, %v", addresses, responses, err)
	}
}
