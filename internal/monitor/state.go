package monitor

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/inode64/netbrida/internal/filelock"
)

// Files of the monitor in the state directory, and limits of its history.
const (
	stateFile    = "monitor.json"
	lockFile     = "monitor.lock"
	stateVersion = 1
	stateMaxSize = 16 << 20
	stateDirMode = 0o700
	mostEvents   = 4096
	// mostPending is how many notices a channel keeps while it cannot deliver them; older ones are dropped.
	mostPending = 500
)

// Types of the events of the history.
const (
	eventOpened      = "opened"
	eventEscalated   = "escalated"
	eventReminded    = "reminded"
	eventResolved    = "resolved"
	eventFailed      = "failed"
	eventRecovered   = "recovered"
	eventUndelivered = "undelivered"
)

var errState = errors.New("unexpected monitor state file")

// finding is a finding of a LAN audit, as its JSON object gives it.
type finding struct {
	At        time.Time `json:"at"`
	Severity  string    `json:"severity"`
	Kind      string    `json:"kind"`
	IP        string    `json:"ip,omitempty"`
	MAC       string    `json:"mac,omitempty"`
	Previous  string    `json:"previous,omitempty"`
	Interface string    `json:"interface,omitempty"`
	Where     string    `json:"where,omitempty"`
	Detail    string    `json:"detail,omitempty"`
	Problem   string    `json:"problem"`
}

// report is what the monitor reads from the JSON object of a LAN audit.
type report struct {
	Notes      []string  `json:"notes"`
	Findings   []finding `json:"findings"`
	Unanswered []string  `json:"unanswered"`
}

// state is what the monitor keeps between runs and the monitor-events function reads.
type state struct {
	Updated time.Time `json:"updated"`
	// Runs is the last run of each audit.
	Runs map[string]*run `json:"runs"`
	// Channels are the notices waiting for each channel, and how its deliveries go.
	Channels map[string]*channel `json:"channels"`
	// Open are the problems that last.
	Open []*issue `json:"open"`
	// Events is the history, oldest first.
	Events  []event `json:"events"`
	Version int     `json:"version"`
	// EverySeconds is how often the audits run, for a reader to tell whether the monitor is late.
	EverySeconds float64 `json:"every_seconds"`
}

// run is how the last run of an audit went.
type run struct {
	Started    time.Time `json:"started"`
	Error      string    `json:"error,omitempty"`
	Notes      []string  `json:"notes,omitempty"`
	Unanswered []string  `json:"unanswered,omitempty"`
	Seconds    float64   `json:"seconds"`
	Alerts     int       `json:"alerts"`
	Warnings   int       `json:"warnings"`
	// Failures counts the runs in a row that failed.
	Failures int `json:"failures"`
}

// issue is a problem the monitor follows while it lasts.
type issue struct {
	Opened   time.Time `json:"opened"`
	LastSeen time.Time `json:"last_seen"`
	// Notified is when the problem was last notified; zero while it was not.
	Notified time.Time `json:"notified,omitzero"`
	Audit    string    `json:"audit"`
	Problem  string    `json:"problem"`
	// NotifiedSeverity is the highest severity notified, empty while none was.
	NotifiedSeverity string `json:"notified_severity,omitempty"`
	// Finding is the latest finding of the problem.
	Finding finding `json:"finding"`
	// Clean counts the runs in a row that did not see it.
	Clean int `json:"clean"`
}

// event is something that happened to a problem, an audit or a channel.
type event struct {
	At     time.Time `json:"at"`
	Opened time.Time `json:"opened,omitzero"`
	// Finding is the latest finding of the problem.
	Finding *finding `json:"finding,omitempty"`
	Type    string   `json:"type"`
	Audit   string   `json:"audit,omitempty"`
	// Channel is the channel that could not deliver, for an undelivered event.
	Channel string `json:"channel,omitempty"`
	Problem string `json:"problem,omitempty"`
	// Detail tells why an audit failed or a channel could not deliver.
	Detail string `json:"detail,omitempty"`
}

// channel holds the notices waiting for one channel and whether its last delivery failed.
type channel struct {
	Error   string  `json:"error,omitempty"`
	Pending []event `json:"pending"`
	// Dropped counts the notices dropped, oldest first, while it could not deliver.
	Dropped  int `json:"dropped,omitempty"`
	Failures int `json:"failures,omitempty"`
}

func newState() *state {
	return &state{
		Updated: time.Time{}, Runs: map[string]*run{}, Channels: map[string]*channel{}, Open: []*issue{},
		Events: []event{}, Version: stateVersion, EverySeconds: 0,
	}
}

// loadState reads the state, empty when there is none yet. A file it does not recognize stops the monitor
// rather than being replaced, as it may belong to a newer netbrida; strict refuses fields it does not know,
// which a reader that only shows the history may skip.
func loadState(path string, strict bool) (*state, error) {
	file, err := os.Open(path) //nolint:gosec // The state directory the configuration names.
	if errors.Is(err, fs.ErrNotExist) {
		return newState(), nil
	}

	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}

	defer file.Close() //nolint:errcheck // Read only.

	data, err := io.ReadAll(io.LimitReader(file, stateMaxSize+1))
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}

	if len(data) > stateMaxSize {
		return nil, fmt.Errorf("%w: %s is larger than %d bytes", errState, path, stateMaxSize)
	}

	loaded := newState()
	decoder := json.NewDecoder(bytes.NewReader(data))

	if strict {
		decoder.DisallowUnknownFields()
	}

	err = decoder.Decode(loaded)
	if err != nil || loaded.Version != stateVersion {
		return nil, fmt.Errorf("%w: %s is not a monitor state of version %d; move it away to start anew",
			errState, path, stateVersion)
	}

	return loaded, nil
}

// save writes the state whole, so readers never see half of it.
func (s *state) save(dir string, now time.Time) error {
	err := os.MkdirAll(dir, stateDirMode)
	if err != nil {
		return fmt.Errorf("state directory: %w", err)
	}

	s.Updated = now

	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return fmt.Errorf("encode monitor state: %w", err)
	}

	err = filelock.Replace(filepath.Join(dir, stateFile), append(data, '\n'))
	if err != nil {
		return fmt.Errorf("write monitor state: %w", err)
	}

	return nil
}

// prune drops events older than kept, and the oldest beyond the limit.
func (s *state) prune(now time.Time, kept time.Duration) {
	s.Events = slices.DeleteFunc(s.Events, func(item event) bool { return now.Sub(item.At) > kept })

	if extra := len(s.Events) - mostEvents; extra > 0 {
		s.Events = slices.Delete(s.Events, 0, extra)
	}
}
