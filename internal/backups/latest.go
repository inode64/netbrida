package backups

import (
	"fmt"
	"os"
	"slices"
	"sort"
	"strings"
	"sync"
	"time"
)

// StampLayout is the time backup functions put after the device name, where Latest reads it:
// name-20260102-150405.cfg.
const StampLayout = "20060102-150405"

// Latest names the files of the newest backup of the device in dir, those named after it with the newest
// time, and that time; none when dir does not exist. A D-Link DGS-1210 leaves two files of one backup.
func Latest(dir, name string) ([]string, time.Time, error) {
	return NewLookup(dir)(name)
}

// Lookup finds the latest backup of each device in one directory listing.
type Lookup func(name string) ([]string, time.Time, error)

// NewLookup shares a listing across the workers of one run. Wait for the first lookup so a caller
// without backup access never reads the directory.
func NewLookup(dir string) Lookup {
	read := sync.OnceValues(func() ([]os.DirEntry, error) { return os.ReadDir(dir) })

	return func(name string) ([]string, time.Time, error) {
		entries, err := read()
		if os.IsNotExist(err) {
			return nil, time.Time{}, nil
		}

		if err != nil {
			return nil, time.Time{}, fmt.Errorf("backups directory: %w", err)
		}

		return latest(entries, name)
	}
}

func latest(entries []os.DirEntry, name string) ([]string, time.Time, error) {
	// os.ReadDir sorts by name. Start at the end of the device's range to inspect newer files first.
	prefix := name + "-"
	end := sort.Search(len(entries), func(i int) bool {
		file := entries[i].Name()

		return file > prefix && !strings.HasPrefix(file, prefix)
	})

	var (
		files  []string
		newest string
		stamp  time.Time
	)

	for _, item := range slices.Backward(entries[:end]) {
		rest, found := strings.CutPrefix(item.Name(), prefix)
		if !found || (newest != "" && !strings.HasPrefix(rest, newest)) {
			break
		}

		if !item.Type().IsRegular() || !backupName(rest) {
			continue
		}

		when := rest[:len(StampLayout)]
		// The backup functions write the stamp from time.Now in this host's zone.
		parsed, err := time.ParseInLocation(StampLayout, when, time.Local) //nolint:gosmopolitan // See above.
		if err != nil {
			continue
		}

		info, err := item.Info()
		if err != nil {
			return nil, time.Time{}, fmt.Errorf("backup %s: %w", item.Name(), err)
		}

		if info.Size() == 0 {
			continue
		}

		newest, stamp = when, parsed

		files = append(files, item.Name())
	}

	slices.Reverse(files)

	return files, stamp, nil
}

// A device name can itself end in a timestamp. Only accept the complete suffixes written by SaveBackup.
func backupName(rest string) bool {
	if len(rest) <= len(StampLayout) {
		return false
	}

	switch rest[len(StampLayout):] {
	case ".cfg", ".bin", ".swb", "-config_1.bin", "-config_2.bin", "-startup-config", "-system.cfg", "-config.ini":
		return true
	}

	return false
}
