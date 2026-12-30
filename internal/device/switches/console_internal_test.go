package switches

import (
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/secret"
)

// The run ends before it connects: what matters is what its output hides from then on. The community is not read by
// these functions, only shown by the switch.
func TestConsoleAndDialogHideTheCommunity(t *testing.T) {
	t.Parallel()

	const community = "fixture-ro-long-name"

	for name, run := range map[string]func(context.Context, *action.Request) error{
		"console": console,
		"dialog": func(ctx context.Context, req *action.Request) error {
			_, err := PlayDialog(ctx, req, "login:\t@USER@\t2\n", nil)

			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			cfg, err := config.Parse([]byte("global:\n  user: admin\n  password: Secret123\n  snmp: {community: " +
				community + "}\ndevices:\n  sw1:\n    address: 192.0.2.1\n    type: switch\n"))
			if err != nil {
				t.Fatal(err)
			}

			req := action.NewRequest(cfg, "sw1", cfg.Devices["sw1"], action.NewArgs(), secret.NewMasker(io.Discard))

			ctx, cancel := context.WithCancel(t.Context())
			cancel()

			err = run(ctx, req)
			if !errors.Is(err, context.Canceled) {
				t.Fatalf("%s of a run that ended = %v; want it canceled", name, err)
			}

			if text := req.Masker.Mask("1  " + community + "  read-only"); strings.Contains(text, community) {
				t.Fatalf("%s shows %q; want the community hidden", name, text)
			}
		})
	}
}

// Twenty ports take sixty commands, more than the limit of a short session.
func TestSessionLimitGrowsWithTheCommands(t *testing.T) {
	t.Parallel()

	const pause = 3 * time.Second

	if limit := sessionLimit(1, pause); limit != consoleTimeout {
		t.Errorf("limit of a command = %s; want %s", limit, consoleTimeout)
	}

	if limit := sessionLimit(65, pause); limit < 65*pause+sessionMargin {
		t.Errorf("limit of 65 commands = %s; want them all to fit", limit)
	}
}
