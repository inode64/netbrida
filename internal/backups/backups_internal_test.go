package backups

import (
	"errors"
	"io"
	"syscall"
	"testing"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/secret"
)

// fullDisk takes half of what it is given.
type fullDisk struct{ io.WriteCloser }

func (f fullDisk) Write(data []byte) (int, error) {
	size, _ := f.WriteCloser.Write(data[:len(data)/2]) //nolint:errcheck // The test fails the write anyway.

	return size, syscall.ENOSPC
}

func TestAFileTheDiskHadNoRoomForIsNoBackup(t *testing.T) {
	t.Parallel()

	cfg := new(config.Config)
	cfg.Global.Backups = t.TempDir()

	store, err := Open(action.NewRequest(cfg, "", nil, action.NewArgs(), secret.NewMasker(io.Discard)))
	if err != nil {
		t.Fatal(err)
	}

	defer store.Close() //nolint:errcheck // Test cleanup.

	const name = "sw1-20260105-101010.cfg"

	file, err := store.root.Create(name)
	if err != nil {
		t.Fatal(err)
	}

	err = store.fill(name, fullDisk{file}, []byte("hostname sw1\n"))
	if err == nil {
		t.Fatal("the write did not fail")
	}

	files, _, err := Latest(cfg.Global.Backups, "sw1")
	if err != nil || len(files) != 0 {
		t.Fatalf("the latest backup is %v, %v; want none", files, err)
	}
}

func TestFreeTellsWhatCreateWouldRefuse(t *testing.T) {
	t.Parallel()

	cfg := new(config.Config)
	cfg.Global.Backups = t.TempDir()

	store, err := Open(action.NewRequest(cfg, "", nil, action.NewArgs(), secret.NewMasker(io.Discard)))
	if err != nil {
		t.Fatal(err)
	}

	defer store.Close() //nolint:errcheck // Test cleanup.

	const name = "sw1.snmprec"

	err = store.Free(name)
	if err != nil {
		t.Fatalf("Free(%s) = %v", name, err)
	}

	_, err = store.Create(name, []byte("x"))
	if err != nil {
		t.Fatal(err)
	}

	for _, taken := range []string{name, "../" + name} {
		err = store.Free(taken)
		if !errors.Is(err, action.ErrArguments) {
			t.Errorf("Free(%s) = %v; want ErrArguments", taken, err)
		}
	}
}
