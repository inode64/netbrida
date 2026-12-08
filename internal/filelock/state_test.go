package filelock_test

import (
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/inode64/netbrida/internal/filelock"
)

const recordFile = "record.json"

var errRecord = errors.New("not a record")

// loadRecord reads the record of dir, empty when there is none yet.
func loadRecord(dir string) (record, error) {
	var read record

	_, err := filelock.ReadJSON(filepath.Join(dir, recordFile), 64, &read, true)

	return read, err
}

func TestUpdateChangesWhatTheFileHeldAndKeepsItWhenItDoesNotLoad(t *testing.T) {
	t.Parallel()

	dir := filepath.Join(t.TempDir(), "state")

	for _, suffix := range []string{"a", "b"} {
		err := filelock.Update(dir, recordFile, loadRecord, func(kept *record) { kept.Name += suffix })
		if err != nil {
			t.Fatal(err)
		}
	}

	kept, err := loadRecord(dir)
	if err != nil || kept.Name != "ab" {
		t.Fatalf("record = %+v, %v", kept, err)
	}

	info, err := os.Stat(dir)
	if err != nil || info.Mode().Perm() != filelock.StateDirMode {
		t.Fatalf("directory = %v, %v", info, err)
	}

	// A file that does not load is left as it is, and nothing is changed.
	err = filelock.Update(dir, recordFile, func(string) (record, error) { return record{Name: ""}, errRecord },
		func(*record) { t.Error("changed a record that did not load") })
	if !errors.Is(err, errRecord) {
		t.Fatalf("Update = %v", err)
	}

	kept, err = loadRecord(dir)
	if err != nil || kept.Name != "ab" {
		t.Fatalf("record after a failed load = %+v, %v", kept, err)
	}
}

func TestForeignTellsAFileOfAnotherVersionOrShape(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		err         error
		version     int
		found, want bool
	}{
		"its version":       {err: nil, found: true, version: 1, want: false},
		"another version":   {err: nil, found: true, version: 2, want: true},
		"no version":        {err: nil, found: true, version: 0, want: true},
		"not JSON":          {err: filelock.ErrNotJSON, found: true, version: 0, want: true},
		"no file":           {err: nil, found: false, version: 0, want: false},
		"not read":          {err: errRecord, found: true, version: 0, want: false},
		"directory missing": {err: errRecord, found: false, version: 0, want: false},
	} {
		if got := filelock.Foreign(test.found, test.err, test.version, 1); got != test.want {
			t.Errorf("%s: Foreign = %t; want %t", name, got, test.want)
		}
	}
}
