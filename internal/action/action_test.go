package action_test

import (
	"io"
	"testing"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/secret"
)

// A device configured with a port, as one behind a port forward, is still reached at its host: the route to it
// gives the address it sends syslog and NTP to.
func TestServerTakesTheRouteToTheHostOfTheAddress(t *testing.T) {
	t.Parallel()

	cfg, err := config.Parse([]byte("global:\n  user: admin\n  password: Secret123\ndevices:\n  sw1:\n    address: " +
		"127.0.0.1:8080\n    type: switch\n"))
	if err != nil {
		t.Fatal(err)
	}

	req := action.NewRequest(cfg, "sw1", cfg.Devices["sw1"], action.NewArgs(), secret.NewMasker(io.Discard))

	server, err := req.Server(t.Context())
	if err != nil || server != "127.0.0.1" {
		t.Fatalf("Server() = %q, %v; want 127.0.0.1", server, err)
	}
}

// Only the web of a device answers on the port its address may name.
func TestHostLeavesOutThePortOfTheWeb(t *testing.T) {
	t.Parallel()

	const (
		ipv4 = "192.0.2.1"
		ipv6 = "2001:db8::5"
	)

	for address, want := range map[string]string{
		ipv4: ipv4, ipv4 + ":8443": ipv4, "sw1.example:81": "sw1.example",
		ipv6: ipv6, "[" + ipv6 + "]": ipv6, "[" + ipv6 + "]:81": ipv6,
	} {
		cfg, err := config.Parse([]byte("global: {user: admin}\ndevices: {sw1: {type: switch, address: \"" + address +
			"\"}}\n"))
		if err != nil {
			t.Fatal(err)
		}

		req := action.NewRequest(cfg, "sw1", cfg.Devices["sw1"], action.NewArgs(), secret.NewMasker(io.Discard))
		if req.Host() != want {
			t.Errorf("Host() of %s = %q; want %q", address, req.Host(), want)
		}
	}
}
