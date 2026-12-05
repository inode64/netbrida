package backups_test

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/backups"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/secret"
)

func TestStoreKeepsFilesInTheBackupsDirectory(t *testing.T) {
	t.Parallel()

	cfg := new(config.Config)
	cfg.Global.Backups = t.TempDir()
	req := action.NewRequest(cfg, "", nil, action.NewArgs(), secret.NewMasker(io.Discard))

	files, err := backups.Open(req)
	if err != nil {
		t.Fatal(err)
	}

	defer files.Close() //nolint:errcheck // Test cleanup.

	for _, bad := range []string{"", "../outside", "/etc/passwd", filepath.Join(req.Backups(), "..", "x")} {
		_, err = files.Read(bad)
		if !errors.Is(err, action.ErrArguments) {
			t.Errorf("Read(%q) error = %v; want ErrArguments", bad, err)
		}
	}

	err = os.Symlink("/etc/hostname", filepath.Join(req.Backups(), "link"))
	if err != nil {
		t.Fatal(err)
	}

	_, err = files.Read("link")
	if err == nil {
		t.Error("Read followed a symbolic link out of the backups directory")
	}

	path, err := files.Create(filepath.Join(req.Backups(), "inside.txt"), []byte("x"))
	if err != nil || path != filepath.Join(req.Backups(), "inside.txt") {
		t.Fatalf("Create with an absolute path inside = %q, %v", path, err)
	}

	_, err = files.Create("inside.txt", []byte("y"))
	if !errors.Is(err, action.ErrArguments) {
		t.Fatalf("Create over an existing file error = %v; want ErrArguments", err)
	}

	data, err := files.Read("inside.txt")
	if err != nil || string(data) != "x" {
		t.Fatalf("Read = %q, %v", data, err)
	}
}
