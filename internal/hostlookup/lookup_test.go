package hostlookup_test

import (
	"context"
	"errors"
	"net"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"

	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/hostlookup"
	"github.com/inode64/netbrida/internal/hostlookup/dnsfake"
)

const (
	printerName = "printer.example.test"
	printerIP   = "192.0.2.44"
	printerMAC  = "00:00:5e:00:53:44"
	printerPTR  = "44.2.0.192.in-addr.arpa"
	printerIPv6 = "2001:db8::44"
)

func settings(t *testing.T, data string) *config.Config {
	t.Helper()

	cfg, err := config.Parse([]byte("global: {dhcp: {type: none}, dns: {disabled: true}}\ndevices: {}\n"))
	if err != nil {
		t.Fatal(err)
	}

	if data != "" {
		path := filepath.Join(t.TempDir(), "dnsmasq.leases")

		err = os.WriteFile(path, []byte(data), 0o600)
		if err != nil {
			t.Fatal(err)
		}

		cfg.Global.DHCP = config.DHCP{Type: config.DHCPDnsmasq, DB: path}
	}

	return cfg
}

func TestDHCPPrecedenceSnapshotAndAmbiguity(t *testing.T) {
	t.Parallel()

	data := "0 " + printerMAC + " " + printerIP + " " + printerName + " *\n"
	cfg := settings(t, data)
	ctx := hostlookup.WithConfig(t.Context(), cfg)

	target, err := hostlookup.Lookup(ctx, cfg, "PRINTER.EXAMPLE.TEST.")
	if err != nil || target.IP.String() != printerIP || target.MAC != printerMAC {
		t.Fatalf("DHCP lookup: %+v, %v", target, err)
	}

	data += "0 00:00:5e:00:53:45 192.0.2.45 " + printerName + " *\n"

	err = os.WriteFile(cfg.Global.DHCP.DB, []byte(data), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	again, err := hostlookup.Lookup(ctx, cfg, printerName)
	if err != nil || again != target {
		t.Fatalf("invocation changed destination: %+v, %v", again, err)
	}

	_, err = hostlookup.Lookup(t.Context(), cfg, printerName)
	if !errors.Is(err, hostlookup.ErrAmbiguous) {
		t.Fatalf("conflicting leases: %v", err)
	}
}

func TestActiveLeaseWinsOverExpiredOnes(t *testing.T) {
	t.Parallel()

	const (
		oldIP   = "192.0.2.45"
		expired = "1 00:00:5e:00:53:45 " + oldIP + " " + printerName + " *\n"
		older   = "1 00:00:5e:00:53:46 192.0.2.46 " + printerName + " *\n"
	)

	cfg := settings(t, expired+"0 "+printerMAC+" "+printerIP+" "+printerName+" *\n"+older)

	target, err := hostlookup.Lookup(t.Context(), cfg, printerName)
	if err != nil || target.IP.String() != printerIP || target.MAC != printerMAC {
		t.Fatalf("active lease among expired ones: %+v, %v", target, err)
	}

	target, err = hostlookup.Lookup(t.Context(), settings(t, expired), printerName)
	if err != nil || target.IP.String() != oldIP {
		t.Fatalf("only an expired lease: %+v, %v", target, err)
	}

	_, err = hostlookup.Lookup(t.Context(), settings(t, expired+older), printerName)
	if !errors.Is(err, hostlookup.ErrAmbiguous) {
		t.Fatalf("two expired leases: %v", err)
	}
}

func TestOrderedDNSForwardReverseAndAmbiguity(t *testing.T) {
	t.Parallel()
	empty := dnsfake.Serve(t, nil)
	server := dnsfake.Serve(t, map[string][]string{
		printerName:         {printerIP},
		printerPTR:          {printerName},
		"dual.example.test": {printerIP, printerIPv6},
	})
	cfg := settings(t, "")
	cfg.Global.DNS = config.DNS{Servers: []string{empty, server}, Timeout: time.Second, Disabled: false}

	target, err := hostlookup.Lookup(t.Context(), cfg, printerName)
	if err != nil || target.IP.String() != printerIP || target.MAC != "" {
		t.Fatalf("DNS fallback: %+v, %v", target, err)
	}

	names, _, err := hostlookup.Names(t.Context(), cfg.Global.DNS, printerIP)
	if err != nil || !slices.Equal(names, []string{printerName}) {
		t.Fatalf("PTR: %v, %v", names, err)
	}

	_, err = hostlookup.Lookup(t.Context(), cfg, "dual.example.test")
	if !errors.Is(err, hostlookup.ErrAmbiguous) {
		t.Fatalf("multiple DNS addresses: %v", err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	cancel()

	_, err = hostlookup.Lookup(ctx, cfg, printerName)
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled DNS: %v", err)
	}
}

func TestInvalidDestinationsAndUnreadableDHCP(t *testing.T) {
	t.Parallel()

	cfg := settings(t, "")
	for _, name := range []string{"192.0.2", "", "space name", "name:22", "missing.example.test"} {
		_, err := hostlookup.Lookup(t.Context(), cfg, name)
		if err == nil {
			t.Errorf("accepted %q", name)
		}
	}

	cfg.Global.DHCP = config.DHCP{Type: config.DHCPDnsmasq, DB: filepath.Join(t.TempDir(), "missing")}

	_, err := hostlookup.Lookup(t.Context(), cfg, printerName)
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("missing configured DHCP database: %v", err)
	}

	target, err := hostlookup.Lookup(t.Context(), cfg, printerIP)
	if err != nil || target.IP.String() != printerIP {
		t.Fatalf("explicit IP needs no database: %+v, %v", target, err)
	}
}

func TestDeviceAliasesStayConfiguredAndRejectAmbiguity(t *testing.T) {
	t.Parallel()

	cfg, err := config.Parse([]byte(`global: {dns: {disabled: true}}
devices:
  printer:
    address: 192.0.2.44
    type: printer
`))
	if err != nil {
		t.Fatal(err)
	}

	leases := settings(t, "0 "+printerMAC+" "+printerIP+" "+printerName+" *\n")
	cfg.Global.DHCP = leases.Global.DHCP

	name, device, err := hostlookup.Device(t.Context(), cfg, printerName)
	if err != nil || name != "printer" || device != cfg.Devices["printer"] {
		t.Fatalf("DHCP device alias: %s, %v", name, err)
	}

	cfg.Devices["duplicate"] = device

	_, _, err = hostlookup.Device(t.Context(), cfg, printerName)
	if !errors.Is(err, hostlookup.ErrAmbiguous) {
		t.Fatalf("shared IP chose an arbitrary configuration: %v", err)
	}

	name, _, err = hostlookup.Device(t.Context(), cfg, "printer")
	if err != nil || name != "printer" {
		t.Fatalf("explicit configured identity: %s, %v", name, err)
	}
}

func TestDNSTimeoutUsesNextServer(t *testing.T) {
	t.Parallel()

	var listen net.ListenConfig

	unanswered, err := listen.ListenPacket(t.Context(), "udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = unanswered.Close() }) //nolint:errcheck // Test cleanup.
	server := dnsfake.Serve(t, map[string][]string{printerName: {printerIP}})
	cfg := settings(t, "")
	cfg.Global.DNS = config.DNS{
		Servers: []string{unanswered.LocalAddr().String(), server}, Timeout: time.Second / 20, Disabled: false,
	}

	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()

	target, err := hostlookup.Lookup(ctx, cfg, printerName)
	if err != nil || target.IP.String() != printerIP {
		t.Fatalf("timeout fallback: %+v, %v", target, err)
	}
}
