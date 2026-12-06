package passwd

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/secret"
)

// Changes on several devices that share a new password file start at once, as parallel MCP calls do: the
// note of each must stay, as it is what tells, after an interruption, which devices may have the new password.
func TestPendingKeepsTheNotesOfChangesStartedAtOnce(t *testing.T) {
	t.Parallel()

	const devices = 8

	dir := t.TempDir()
	lines := make([]string, 0, devices+1)
	lines = append(lines, "global:\n  user: admin\n  password: Old1\ndevices:\n")

	for index := range devices {
		lines = append(lines, fmt.Sprintf("  ups%d:\n    address: 192.0.2.%d\n    type: ups\n", index, index+1))
	}

	cfg, err := config.Parse([]byte(strings.Join(lines, "")))
	if err != nil {
		t.Fatal(err)
	}

	file := filepath.Join(dir, "new.pass")

	for range 10 {
		var group sync.WaitGroup

		for index := range devices {
			name := fmt.Sprintf("ups%d", index)
			req := action.NewRequest(cfg, name, cfg.Devices[name], action.NewArgs(), secret.NewMasker(io.Discard))

			group.Go(func() {
				pendingErr := pending(file, req, true)
				if pendingErr != nil {
					t.Error(pendingErr)
				}
			})
		}

		group.Wait()

		data, err := os.ReadFile(file + pendingSuffix) //nolint:gosec // A file of the test directory.
		if err != nil || strings.Count(string(data), "\n") != devices {
			t.Fatalf("pending notes = %q, %v; want one per device", data, err)
		}

		err = os.Remove(file + pendingSuffix)
		if err != nil {
			t.Fatal(err)
		}
	}
}
