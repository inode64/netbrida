package canary

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/inode64/netbrida/internal/filelock"
)

// The connections are kept in one file of the state directory, bounded in size, time and count.
const (
	// File is the name of the state file.
	File         = "canary.json"
	version      = 1
	limit        = 4 << 20
	retention    = 7 * 24 * time.Hour
	mostHits     = 4096
	stateDirMode = 0o700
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
	if errors.Is(err, filelock.ErrNotJSON) || found && err == nil && read.Version != version {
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

// Update reads the state in dir, lets change update it and writes it back without the connections older than
// the retention, under a lock of the file.
func Update(dir string, now time.Time, change func(*State)) error {
	err := os.MkdirAll(dir, stateDirMode)
	if err != nil {
		return fmt.Errorf("create the state directory: %w", err)
	}

	path := filepath.Join(dir, File)

	unlock, err := filelock.Dir(path)
	if err != nil {
		return fmt.Errorf("canary state: %w", err)
	}

	defer unlock()

	state, err := Load(dir)
	if err != nil {
		return err
	}

	change(&state)

	state.Updated = now
	state.Hits = slices.DeleteFunc(state.Hits, func(hit Hit) bool { return now.Sub(hit.Last) > retention })
	state.Hits = state.Hits[max(len(state.Hits)-mostHits, 0):]

	err = filelock.WriteJSON(path, state)
	if err != nil {
		return fmt.Errorf("canary state: %w", err)
	}

	return nil
}
