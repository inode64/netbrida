package backups

import (
	"fmt"
	"os"
	"regexp"
	"slices"
	"strings"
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
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return nil, time.Time{}, nil
	}

	if err != nil {
		return nil, time.Time{}, fmt.Errorf("backups directory: %w", err)
	}

	var files []string

	newest := ""

	for _, item := range entries {
		rest, found := strings.CutPrefix(item.Name(), name+"-")
		when := backupStamp.FindString(rest)

		if !found || when == "" || !item.Type().IsRegular() || when < newest {
			continue
		}

		if when > newest {
			newest, files = when, files[:0]
		}

		files = append(files, item.Name())
	}

	slices.Sort(files)

	// The backup functions write the stamp from time.Now in this host's zone.
	stamp, err := time.ParseInLocation(StampLayout, newest, time.Local) //nolint:gosmopolitan // See above.
	if err != nil {
		stamp = time.Time{}
	}

	return files, stamp, nil
}
