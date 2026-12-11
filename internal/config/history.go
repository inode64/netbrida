package config

import (
	"cmp"
	"fmt"
	"path/filepath"
	"time"
)

// Defaults and bounds of the history.
const (
	defaultHistoryRetention = 365 * 24 * time.Hour
	leastHistoryRetention   = 24 * time.Hour
	mostHistoryRetention    = 10 * 365 * 24 * time.Hour
)

// History sets up the database where the LAN audits record what they find, wherever they run, and netbrida
// monitor what it does with it.
type History struct {
	// Path is the SQLite database; empty is history.db in the state directory.
	Path string `yaml:"path"`
	// Retention is how long an entry is kept after it was last reported, 365 days by default.
	Retention time.Duration `yaml:"retention"`
	// Disabled records nothing; what was recorded can still be read.
	Disabled bool `yaml:"disabled"`
}

// Kept is how long the history keeps an entry after it was last reported.
func (h *History) Kept() time.Duration { return cmp.Or(h.Retention, defaultHistoryRetention) }

func (h *History) validate() error {
	if h.Path != "" && !filepath.IsAbs(h.Path) {
		return fmt.Errorf("%w: history path %q is not an absolute path", ErrInvalid, h.Path)
	}

	if h.Retention != 0 && (h.Retention < leastHistoryRetention || h.Retention > mostHistoryRetention) {
		return fmt.Errorf("%w: history retention must be from %s to %s", ErrInvalid, leastHistoryRetention,
			mostHistoryRetention)
	}

	return nil
}
