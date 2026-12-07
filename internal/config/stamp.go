package config

import "os"

// Stamp tells whether the configuration file changed: its modification time and size.
type Stamp struct {
	modified, size int64
}

// StampOf stamps the file at path; an empty path, a configuration not read from a file, has none.
func StampOf(path string) Stamp {
	if path == "" {
		return Stamp{modified: 0, size: 0}
	}

	info, err := os.Stat(path)
	if err != nil {
		return Stamp{modified: 0, size: 0}
	}

	return Stamp{modified: info.ModTime().UnixNano(), size: info.Size()}
}
