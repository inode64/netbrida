// Package switchtest holds what the tests of the switch families share: a request on a configured switch and
// running one of their functions by name.
package switchtest

import (
	"bytes"
	"fmt"
	"path/filepath"
	"testing"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/secret"
)

const (
	// Password is the password of the admin user of the configured switch.
	Password = "Secret123"
	// Server is the address the switch reaches this host by, so no function looks for a route to a fake.
	Server = "192.0.2.10"
)

// Request returns a request on the switch sw1 of family at address, logging in as admin with Password and
// keeping backups in backups, and the buffer its output goes to.
func Request(t *testing.T, family, address, backups string, args action.Args) (*action.Request, *bytes.Buffer) {
	t.Helper()

	cfg, err := config.Parse(fmt.Appendf(nil, "global:\n  user: admin\n  password: %s\n  server: %s\n"+
		"  backups: %s\ndevices:\n  sw1:\n    address: %q\n    type: switch\n", Password, Server, backups, address))
	if err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer

	req := action.NewRequest(cfg, "sw1", cfg.Devices["sw1"], args, secret.NewMasker(&out))
	req.Family = family

	return req, &out
}

// Run runs the function name of specs on req and flushes its output, failing the test when there is none.
func Run(t *testing.T, specs []*action.Spec, req *action.Request, name string) error {
	t.Helper()

	for _, spec := range specs {
		if spec.Name == name {
			err := spec.Run(t.Context(), req)

			flushErr := req.Masker.Flush()
			if err == nil {
				err = flushErr
			}

			return err
		}
	}

	t.Fatalf("no function %s", name)

	return nil
}

// RestoreAWebPage runs the restore of specs with a backup that is the login page of a switch.
func RestoreAWebPage(t *testing.T, specs []*action.Spec, req *action.Request) error {
	t.Helper()

	path, err := uniform.SaveBackup(req, ".cfg", []byte("<html><body>login</body></html>"))
	if err != nil {
		t.Fatal(err)
	}

	req.Args.Set(uniform.ParamFile, filepath.Base(path))

	return Run(t, specs, req, uniform.Restore)
}
