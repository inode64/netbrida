package filelock_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/inode64/netbrida/internal/filelock"
)

func TestReplaceLeavesOnlyTheNewOwnerOnlyFile(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	path := filepath.Join(dir, "state.json")

	for _, text := range []string{"first\n", "second\n"} {
		err := filelock.Replace(path, []byte(text))
		if err != nil {
			t.Fatal(err)
		}
	}

	data, err := os.ReadFile(path) //nolint:gosec // A file of the test directory.
	if err != nil || string(data) != "second\n" {
		t.Fatalf("Replace left %q, %v", data, err)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}

	if info.Mode().Perm() != 0o600 {
		t.Fatalf("Replace left mode %v; want 0600", info.Mode().Perm())
	}

	entries, err := os.ReadDir(dir)
	if err != nil || len(entries) != 1 {
		t.Fatalf("Replace left %d files, %v; want only the file", len(entries), err)
	}
}

func TestReplaceFailsInAMissingDirectory(t *testing.T) {
	t.Parallel()

	err := filelock.Replace(filepath.Join(t.TempDir(), "missing", "state.json"), []byte("x"))
	if err == nil {
		t.Fatal("Replace in a missing directory succeeded")
	}
}
