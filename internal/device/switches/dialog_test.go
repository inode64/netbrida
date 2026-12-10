package switches_test

import (
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/switches"
	"github.com/inode64/netbrida/internal/transport/telnet"
)

// loginDialog logs in on the console with the credentials of the device.
const loginDialog = "login:\t@USER@\t2\nPassword:\t@PASSWORD@\t2\n"

func writePrivate(t *testing.T, path, text string) {
	t.Helper()

	err := os.WriteFile(path, []byte(text), 0o600)
	if err != nil {
		t.Fatal(err)
	}
}

// dialogSetup writes a configuration with one switch on this host and returns it with the catalog of the
// functions every family shares.
func dialogSetup(t *testing.T, dir string) (*config.Config, *action.Catalog) {
	t.Helper()

	writePrivate(t, filepath.Join(dir, "current"), "Current1\n")

	path := filepath.Join(dir, "netbrida.yaml")
	writePrivate(t, path, "global:\n  user: admin\n  password_file: "+filepath.Join(dir, "current")+
		"\ndevices:\n  sw1:\n    address: 127.0.0.1\n    type: switch\n    family: dlink-dgs1210\n")

	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}

	set := switches.NewSet()

	catalog, err := action.NewCatalog([]action.Kind{set.Kind()}, set.Specs())
	if err != nil {
		t.Fatal(err)
	}

	return cfg, catalog
}

func playDialog(t *testing.T, cfg *config.Config, catalog *action.Catalog, path string, variables []string) error {
	t.Helper()

	args := action.NewArgs()
	args.Set("file", path)
	args.Set("variables", variables)

	var out bytes.Buffer

	return catalog.Run(t.Context(), &action.Invocation{
		Progress: nil, Access: nil, Config: cfg, Out: &out, Args: args, Device: "sw1", Function: "dialog",
		Limit: config.LevelAdmin,
	})
}

// A dialog drives a configuration mode step by step, so one that cannot be played whole stops before it
// connects. The switch is this host, whose telnet port the tests leave closed: connecting would fail with
// another error.
func TestDialogStopsBeforeConnectingWhenItCannotPlay(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		want      error
		name      string
		dialog    string
		variables []string
	}{
		{name: "two fields", dialog: "login:\t@USER@\n", variables: nil, want: telnet.ErrSyntax},
		{name: "bad seconds", dialog: "login:\t@USER@\tsoon\n", variables: nil, want: telnet.ErrSyntax},
		{
			name: "variable without value", dialog: loginDialog + ">\tconfig snmp system_name @NAME@\t2\n",
			variables: nil, want: telnet.ErrSyntax,
		},
		{name: "variable not NAME=value", dialog: loginDialog, variables: []string{"NAME"}, want: action.ErrArguments},
		{
			name: "larger than a dialog", dialog: loginDialog + strings.Repeat(";; padding\n", 6000),
			variables: nil, want: action.ErrArguments,
		},
		{name: "missing file", dialog: "", variables: nil, want: fs.ErrNotExist},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			dir := t.TempDir()
			cfg, catalog := dialogSetup(t, dir)

			path := filepath.Join(dir, "dialog")
			if test.dialog != "" {
				writePrivate(t, path, test.dialog)
			}

			err := playDialog(t, cfg, catalog, path, test.variables)
			if !errors.Is(err, test.want) {
				t.Fatalf("dialog error = %v; want %v", err, test.want)
			}
		})
	}
}
