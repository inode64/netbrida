package backups_test

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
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

func TestLookupSharesOneListingUntilTheNextRun(t *testing.T) {
	t.Parallel()

	const (
		first  = "sw1-20260105-101010.cfg"
		second = "sw2-20260106-101010.cfg"
	)

	dir := t.TempDir()
	lookup := backups.NewLookup(dir)

	err := os.WriteFile(filepath.Join(dir, first), []byte("hostname sw1"), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	files, _, err := lookup("sw1")
	if err != nil || len(files) != 1 || files[0] != first {
		t.Fatalf("first lookup = %v, %v; want %s", files, err, first)
	}

	err = os.WriteFile(filepath.Join(dir, second), []byte("hostname sw2"), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	files, _, err = lookup("sw2")
	if err != nil || len(files) != 0 {
		t.Fatalf("same run = %v, %v; want no files for sw2 yet", files, err)
	}

	files, _, err = backups.Latest(dir, "sw2")
	if err != nil || len(files) != 1 || files[0] != second {
		t.Fatalf("next run = %v, %v; want %s", files, err, second)
	}
}

func TestLatestSkipsFilesThatAreNotBackups(t *testing.T) {
	t.Parallel()

	const valid = "sw1-20260228-120000.cfg"

	for _, other := range []string{
		"sw1-20260229-120000.cfg",
		"sw1-20260301-240000.cfg",
		"sw1-20260301-1200000.cfg",
		"sw1-20260301-120000.cfg.tmp",
		"sw1-20260301-120000.snmprec",
		"sw1-20260301-120000-20260301-130000.cfg",
		"sw1-download-20260301-120000-config.ini",
	} {
		dir := t.TempDir()

		for _, name := range []string{valid, other} {
			err := os.WriteFile(filepath.Join(dir, name), []byte("hostname sw1"), 0o600)
			if err != nil {
				t.Fatal(err)
			}
		}

		files, stamp, err := backups.Latest(dir, "sw1")
		if err != nil || len(files) != 1 || files[0] != valid ||
			stamp.Format(backups.StampLayout) != "20260228-120000" {
			t.Errorf("with %s, latest = %v, %v, %v; want %s and its time", other, files, stamp, err, valid)
		}
	}
}

func TestLatestGroupsAllBackupFormatsByTime(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()

	suffixes := []string{
		"-config.ini", "-config_1.bin", "-config_2.bin", "-startup-config", "-system.cfg", ".bin", ".cfg", ".swb",
	}
	want := make([]string, 0, len(suffixes))

	for _, suffix := range suffixes {
		name := "sw1-20260228-120000" + suffix

		err := os.WriteFile(filepath.Join(dir, name), []byte("config"), 0o600)
		if err != nil {
			t.Fatal(err)
		}

		want = append(want, name)
	}

	files, _, err := backups.Latest(dir, "sw1")
	if err != nil || !slices.Equal(files, want) {
		t.Fatalf("latest = %v, %v; want %v", files, err, want)
	}
}

func TestLatestSkipsAnEmptyConfiguration(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()

	err := os.WriteFile(filepath.Join(dir, "sw1-20261206-100000.cfg"), nil, 0o600)
	if err != nil {
		t.Fatal(err)
	}

	files, stamp, err := backups.Latest(dir, "sw1")
	if err != nil || len(files) != 0 || !stamp.IsZero() {
		t.Errorf("empty configuration counted as a backup: %v, %v, %v", files, stamp, err)
	}
}
