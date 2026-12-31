package canary

import (
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"time"

	"github.com/inode64/netbrida/internal/filelock"
)

// The connections are kept in one file of the state directory, bounded in size, time and count.
const (
	// File is the name of the state file.
	File      = "canary.json"
	version   = 1
	limit     = 4 << 20
	retention = 7 * 24 * time.Hour
	// MostHits is how many connections the state keeps, the latest ones.
	MostHits = 4096
)

// ErrState tells that the state file is not one this version writes.
var ErrState = errors.New("canary state")

// State is what the monitor recorded of its canary.
type State struct {
	Updated time.Time `json:"updated"`
	// MissedAt is the last time connections were left out.
	MissedAt time.Time `json:"missed_at,omitzero"`
	// Error is why the monitor does not listen, empty while it does; Listening, the addresses and ports.
	Error     string   `json:"error,omitempty"`
	Listening []string `json:"listening"`
	Hits      []Hit    `json:"hits"`
	// Missed counts the connections left out since the file exists because too many sources connected.
	Missed  int `json:"missed,omitempty"`
	Version int `json:"version"`
}

// Load reads the state in dir: empty when there is none yet.
func Load(dir string) (State, error) {
	state := State{
		Updated: time.Time{}, MissedAt: time.Time{}, Error: "", Listening: []string{}, Hits: []Hit{}, Missed: 0,
		Version: version,
	}

	var read State

	found, err := filelock.ReadJSON(filepath.Join(dir, File), limit, &read, true)
	if filelock.Foreign(found, err, read.Version, version) {
		return state, fmt.Errorf("%w: %s in %s is not a state this netbrida writes; move it away", ErrState, File, dir)
	}

	if err != nil || !found {
		return state, err
	}

	if read.Listening == nil {
		read.Listening = []string{}
	}

	if read.Hits == nil {
		read.Hits = []Hit{}
	}

	return read, nil
}

// KeepRecent discards a group only once its last connection falls outside the window.
func (s *State) KeepRecent(now time.Time, window time.Duration) {
	s.Hits = slices.DeleteFunc(s.Hits, func(hit Hit) bool { return now.Sub(hit.Last) > window })
}

// Update reads the state in dir, lets change update it and writes it back without the connections older than
// the retention, under a lock of the file.
func Update(dir string, now time.Time, change func(*State)) error {
	return filelock.Update(dir, File, Load, func(state *State) {
		change(state)

		state.Updated = now
		state.KeepRecent(now, retention)
		state.Hits = state.Hits[max(len(state.Hits)-MostHits, 0):]
	})
}
