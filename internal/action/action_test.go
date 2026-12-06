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
