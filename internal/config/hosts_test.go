package config_test

import (
	"errors"
	"testing"
	"time"

	"github.com/inode64/netbrida/internal/config"
)

func TestHostsReadTheirDefaults(t *testing.T) {
	t.Parallel()

	cfg, err := config.Parse([]byte("global:\n  lan:\n    hosts:\n" +
		"      - {description: Printer, ip: 192.0.2.50, mac: '00-00-5E-00-53-01'}\n" +
		"      - {ip: 192.0.2.51, mac: '00:00:5e:00:53:01', watch: [offline], offline_after: 1h}\n"))
	if err != nil {
		t.Fatal(err)
	}

	printer, alias := &cfg.Global.LAN.Hosts[0], &cfg.Global.LAN.Hosts[1]
	if printer.HardwareAddr() != "00:00:5e:00:53:01" || printer.Addr().String() != "192.0.2.50" ||
		printer.Name() != "Printer (192.0.2.50)" || printer.Unseen() != 10*time.Minute ||
		!printer.Watches(config.WatchIP) || !printer.Watches(config.WatchOffline) {
		t.Errorf("printer = %+v", printer)
	}

	if alias.Name() != "192.0.2.51" || alias.Unseen() != time.Hour || alias.Watches(config.WatchMAC) ||
		!alias.Watches(config.WatchOffline) {
		t.Errorf("second address = %+v", alias)
	}
}

func TestHostsRejectInvalidEntries(t *testing.T) {
	t.Parallel()

	const mac = "mac: '00:00:5e:00:53:01'"

	for name, host := range map[string]string{
		"no address":    "{" + mac + "}",
		"prefix":        "{ip: 192.0.2.0/24, " + mac + "}",
		"IPv6":          "{ip: '2001:db8::1', " + mac + "}",
		"no MAC":        "{ip: 192.0.2.50}",
		"long MAC":      "{ip: 192.0.2.50, mac: '00:00:5e:00:53:01:02:03'}",
		"unknown watch": "{ip: 192.0.2.50, " + mac + ", watch: [vlan]}",
		"switch alone":  "{ip: 192.0.2.50, " + mac + ", switch: sw}",
		"port alone":    "{ip: 192.0.2.50, " + mac + ", port: '1'}",
		"short offline": "{ip: 192.0.2.50, " + mac + ", offline_after: 30s}",
		"long offline":  "{ip: 192.0.2.50, " + mac + ", offline_after: 48h}",
		"same address":  "{ip: 192.0.2.50, " + mac + "}\n      - {ip: 192.0.2.50, mac: '00:00:5e:00:53:02'}",
	} {
		_, err := config.Parse([]byte("global:\n  lan:\n    hosts:\n      - " + host + "\n"))
		if !errors.Is(err, config.ErrInvalid) {
			t.Errorf("%s: Parse() = %v; want ErrInvalid", name, err)
		}
	}
}
