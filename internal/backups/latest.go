package backups

import (
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"
)

// StampLayout is the time backup functions put after the device name, where Latest reads it:
// name-20260102-150405.cfg.
const StampLayout = "20060102-150405"

// backupStamp matches StampLayout at the start of what follows the device name.
var backupStamp = regexp.MustCompile(`^\d{8}-\d{6}`)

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

		files, stamp := latest(entries, name)

		return files, stamp, nil
	}
}

func latest(entries []os.DirEntry, name string) ([]string, time.Time) {
	// os.ReadDir sorts by name, so all candidates are together and already in filename order.
	prefix := name + "-"
	start, _ := slices.BinarySearchFunc(entries, prefix, func(entry os.DirEntry, key string) int {
		return strings.Compare(entry.Name(), key)
	})

	var files []string

	newest := ""

	for _, item := range entries[start:] {
		rest, found := strings.CutPrefix(item.Name(), prefix)
		if !found {
			break
		}

		when := backupStamp.FindString(rest)
		if when == "" || !item.Type().IsRegular() || when < newest {
			continue
		}

		if when > newest {
			newest, files = when, files[:0]
		}

		files = append(files, item.Name())
	}

	// The backup functions write the stamp from time.Now in this host's zone.
	stamp, err := time.ParseInLocation(StampLayout, newest, time.Local) //nolint:gosmopolitan // See above.
	if err != nil {
		stamp = time.Time{}
	}

	return files, stamp
}
