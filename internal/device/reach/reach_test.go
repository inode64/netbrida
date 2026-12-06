package reach_test

import (
	"errors"
	"fmt"
	"io"
	"net"
	"testing"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/reach"
	"github.com/inode64/netbrida/internal/secret"
)

func request(t *testing.T, address string) *action.Request {
	t.Helper()

	cfg, err := config.Parse(fmt.Appendf(nil, "global:\n  user: admin\n  password: Secret123\n"+
		"devices:\n  sw1:\n    address: %q\n    type: switch\n", address))
	if err != nil {
		t.Fatal(err)
	}

	return action.NewRequest(cfg, "sw1", cfg.Devices["sw1"], action.NewArgs(), secret.NewMasker(io.Discard))
}

// A device that never left tells a reboot order that did nothing; one that left and stayed away tells a device
// that did not come back. The callers advise differently on each, so neither error may pass for the other.
func TestBounceTellsNotRebootedFromNotBack(t *testing.T) {
	t.Parallel()

	var listen net.ListenConfig

	stays, err := listen.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = stays.Close() }) //nolint:errcheck // Test cleanup.

	err = reach.Bounce(t.Context(), request(t, stays.Addr().String()), "", 0, 0)
	if !errors.Is(err, reach.ErrNotDown) || errors.Is(err, reach.ErrNotBack) {
		t.Errorf("Bounce() on a device that stays up = %v; want ErrNotDown only", err)
	}

	gone, err := listen.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	address := gone.Addr().String()

	err = gone.Close()
	if err != nil {
		t.Fatal(err)
	}

	err = reach.Bounce(t.Context(), request(t, address), "", 0, 0)
	if !errors.Is(err, reach.ErrNotBack) || errors.Is(err, reach.ErrNotDown) {
		t.Errorf("Bounce() on a device that stays away = %v; want ErrNotBack only", err)
	}
}
