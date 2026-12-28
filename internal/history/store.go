// Package history keeps in a SQLite database what the LAN audits find, wherever they run, and what netbrida
// monitor does with it, for the history function to read back.
package history

import (
	"cmp"
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/filelock"

	// SQLite in Go, for a binary built without cgo.
	_ "modernc.org/sqlite"
)

const (
	fileName      = "history.db"
	schemaVersion = 1
	// sameWithin is how long after its last report a finding reported again updates its entry rather than
	// opening another: a problem that lasts is one entry, one that comes back days later another.
	sameWithin = 24 * time.Hour
	// Only writers set WAL and take the write lock before reading what they update.
	timeout      = "_pragma=busy_timeout(10000)"
	writeOptions = timeout + "&_pragma=journal_mode(WAL)&_txlock=immediate"
	readOptions  = timeout + "&mode=ro"
)

var errSchema = errors.New("unexpected history database")

// uriPath escapes what a SQLite URI filename reads as the start of its query or fragment, or as an escape.
func uriPath(path string) string {
	return strings.NewReplacer("%", "%25", "?", "%3f", "#", "%23").Replace(path)
}

// schema creates the tables. Times are Unix nanoseconds, UTC. A finding lasts from first_seen to last_seen, the
// times it tells or, without one, of the runs that reported it, the last of them at reported.
//
// Every writer runs it, since it also drops the indexes that earlier releases made and no query needs. Neither
// change raises schemaVersion: those releases work with these indexes, and would refuse a newer version.
const schema = `
CREATE TABLE IF NOT EXISTS findings (
	id INTEGER PRIMARY KEY,
	audit TEXT NOT NULL,
	problem TEXT NOT NULL,
	severity TEXT NOT NULL,
	kind TEXT NOT NULL,
	ip TEXT NOT NULL,
	mac TEXT NOT NULL,
	previous TEXT NOT NULL,
	interface TEXT NOT NULL,
	place TEXT NOT NULL,
	detail TEXT NOT NULL,
	first_seen INTEGER NOT NULL,
	last_seen INTEGER NOT NULL,
	reported INTEGER NOT NULL,
	reports INTEGER NOT NULL
);
DROP INDEX IF EXISTS findings_same;
DROP INDEX IF EXISTS findings_ip;
DROP INDEX IF EXISTS findings_mac;
CREATE INDEX IF NOT EXISTS findings_recent ON findings (ip, mac, reported);
CREATE INDEX IF NOT EXISTS findings_reported ON findings (reported);
CREATE TABLE IF NOT EXISTS events (
	id INTEGER PRIMARY KEY,
	at INTEGER NOT NULL,
	opened INTEGER NOT NULL,
	type TEXT NOT NULL,
	audit TEXT NOT NULL,
	channel TEXT NOT NULL,
	problem TEXT NOT NULL,
	detail TEXT NOT NULL,
	found_at INTEGER NOT NULL,
	severity TEXT NOT NULL,
	kind TEXT NOT NULL,
	ip TEXT NOT NULL,
	mac TEXT NOT NULL,
	previous TEXT NOT NULL,
	interface TEXT NOT NULL,
	place TEXT NOT NULL,
	found_detail TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS events_at ON events (at);
`

// sameEntry finds the entry that a finding reported again updates. findings_recent serves it with the addresses
// and the day alone: few problems of one address are that recent, and the longer texts would double the index.
const sameEntry = `SELECT id FROM findings WHERE audit = ? AND problem = ? AND severity = ?
	AND ip = ? AND mac = ? AND previous = ? AND reported BETWEEN ? AND ? ORDER BY reported DESC LIMIT 1`

// Finding is a finding of a LAN audit, as its JSON object gives it.
type Finding struct {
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

// Rewrite changes with change the texts that may name a device.
func (f *Finding) Rewrite(change func(text string) string) {
	f.Previous, f.Where = change(f.Previous), change(f.Where)
	f.Detail, f.Problem = change(f.Detail), change(f.Problem)
}

// Event is something the monitor did with a problem, or that happened to an audit or a channel.
type Event struct {
	At     time.Time `json:"at"`
	Opened time.Time `json:"opened,omitzero"`
	// Finding is the latest finding of the problem.
	Finding *Finding `json:"finding,omitempty"`
	Type    string   `json:"type"`
	Audit   string   `json:"audit,omitempty"`
	// Channel is the channel that could not deliver, for an undelivered event.
	Channel string `json:"channel,omitempty"`
	Problem string `json:"problem,omitempty"`
	// Detail tells why an audit failed or a channel could not deliver.
	Detail string `json:"detail,omitempty"`
}

// Rewrite changes with change the texts that may name a device.
func (e *Event) Rewrite(change func(text string) string) {
	e.Problem, e.Detail = change(e.Problem), change(e.Detail)

	if e.Finding != nil {
		e.Finding.Rewrite(change)
	}
}

// found is the finding of the event, an empty one when it has none.
func (e *Event) found() *Finding {
	if e.Finding != nil {
		return e.Finding
	}

	return &Finding{
		At: time.Time{}, Severity: "", Kind: "", IP: "", MAC: "", Previous: "", Interface: "", Where: "", Detail: "",
		Problem: "",
	}
}

// Path is the database of the history of cfg.
func Path(cfg *config.Config) string {
	return cmp.Or(cfg.Global.History.Path, filepath.Join(action.StateDir(cfg), fileName))
}

// Store is an open history.
type Store struct {
	db *sql.DB
}

// Open opens the history at path, creating it with its tables, for its owner alone, when missing. It refuses a
// database a newer netbrida wrote.
func Open(ctx context.Context, path string) (*Store, error) {
	err := os.MkdirAll(filepath.Dir(path), filelock.StateDirMode)
	if err != nil {
		return nil, fmt.Errorf("history directory: %w", err)
	}

	// SQLite would create the file with the mode the umask leaves, and the history tells who is on the network.
	file, err := os.OpenFile(path, os.O_RDONLY|os.O_CREATE, 0o600) //nolint:gosec // The configuration names it.
	if err != nil {
		return nil, fmt.Errorf("history: %w", err)
	}

	_ = file.Close() //nolint:errcheck // Only created.

	return connect(ctx, path, false)
}

func connect(ctx context.Context, path string, readOnly bool) (*Store, error) {
	options := writeOptions
	if readOnly {
		options = readOptions
	}

	database, err := sql.Open("sqlite", "file:"+uriPath(path)+"?"+options)
	if err != nil {
		return nil, fmt.Errorf("open the history %s: %w", path, err)
	}

	// One connection: a run writes from one goroutine, and SQLite takes one writer anyway.
	database.SetMaxOpenConns(1)

	store := &Store{db: database}

	err = store.prepare(ctx, path, readOnly)
	if err != nil {
		_ = database.Close() //nolint:errcheck // The error that matters is the one returned.

		return nil, err
	}

	return store, nil
}

// Close closes the database.
func (s *Store) Close() error {
	err := s.db.Close()
	if err != nil {
		return fmt.Errorf("close the history: %w", err)
	}

	return nil
}

// Record keeps what a run of audit found at now: a finding reported again within sameWithin of its last report,
// with the same audit, problem, severity, addresses and previous value, updates its entry. It then drops
// what was last reported before kept.
func (s *Store) Record(ctx context.Context, audit string, found []Finding, now time.Time, kept time.Duration) error {
	return s.write(ctx, now, kept, func(batch *sql.Tx) error {
		for index := range found {
			err := record(ctx, batch, audit, &found[index], now)
			if err != nil {
				return err
			}
		}

		return nil
	})
}

func record(ctx context.Context, batch *sql.Tx, audit string, item *Finding, now time.Time) error {
	seen := cmp.Or(item.At, now).UnixNano()

	var entry int64

	// Concurrent runs may acquire the write lock in the opposite order to their reports.
	err := batch.QueryRowContext(ctx, sameEntry, audit, item.Problem, item.Severity, item.IP, item.MAC,
		item.Previous, now.Add(-sameWithin).UnixNano(), now.Add(sameWithin).UnixNano()).Scan(&entry)
	if errors.Is(err, sql.ErrNoRows) {
		_, err = batch.ExecContext(ctx, `INSERT INTO findings (audit, problem, severity, kind, ip, mac, previous,
			interface, place, detail, first_seen, last_seen, reported, reports)
			VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)`, audit, item.Problem, item.Severity, item.Kind,
			item.IP, item.MAC, item.Previous, item.Interface, item.Where, item.Detail, seen, seen, now.UnixNano())
	} else if err == nil {
		// The latest report tells the port and the detail, but what it leaves out stays.
		_, err = batch.ExecContext(ctx, `UPDATE findings SET first_seen = min(first_seen, ?1),
			last_seen = max(last_seen, ?1), reported = max(reported, ?2), reports = reports + 1,
			interface = iif(interface = '' OR (?2 >= reported AND ?3 <> ''), ?3, interface),
			place = iif(place = '' OR (?2 >= reported AND ?4 <> ''), ?4, place),
			detail = iif(detail = '' OR (?2 >= reported AND ?5 <> ''), ?5, detail)
			WHERE id = ?6`, seen, now.UnixNano(), item.Interface,
			item.Where, item.Detail, entry)
	}

	if err != nil {
		return fmt.Errorf("record a finding in the history: %w", err)
	}

	return nil
}

// RecordEvents keeps events of the monitor, then drops what is older than kept.
func (s *Store) RecordEvents(ctx context.Context, events []Event, now time.Time, kept time.Duration) error {
	return s.write(ctx, now, kept, func(batch *sql.Tx) error {
		for index := range events {
			item := &events[index]
			found := item.found()

			_, err := batch.ExecContext(ctx, `INSERT INTO events (at, opened, type, audit, channel, problem, detail,
				found_at, severity, kind, ip, mac, previous, interface, place, found_detail)
				VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`, item.At.UnixNano(), unixNano(item.Opened),
				item.Type, item.Audit, item.Channel, item.Problem, item.Detail, unixNano(found.At), found.Severity,
				found.Kind, found.IP, found.MAC, found.Previous, found.Interface, found.Where, found.Detail)
			if err != nil {
				return fmt.Errorf("record an event in the history: %w", err)
			}
		}

		return nil
	})
}

// prepare checks the version. Only a writer may bring the schema up to date, under the write lock.
func (s *Store) prepare(ctx context.Context, path string, readOnly bool) error {
	batch, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("%w: %s: %w", errSchema, path, err)
	}

	defer func() { _ = batch.Rollback() }() //nolint:errcheck // After a commit there is nothing to roll back.

	var version int

	err = batch.QueryRowContext(ctx, "PRAGMA user_version").Scan(&version)
	if err != nil {
		return fmt.Errorf("%w: %s: %w", errSchema, path, err)
	}

	if version > schemaVersion {
		return fmt.Errorf("%w: %s is of version %d, and this netbrida writes %d; a newer netbrida wrote it",
			errSchema, path, version, schemaVersion)
	}

	if readOnly && version != schemaVersion {
		return fmt.Errorf("%w: %s has version %d, expected %d", errSchema, path, version, schemaVersion)
	}

	if readOnly {
		return nil
	}

	statements := schema
	if version != schemaVersion {
		// Setting the version writes to the file even when it is the same.
		statements += fmt.Sprintf("PRAGMA user_version = %d;", schemaVersion)
	}

	_, err = batch.ExecContext(ctx, statements)
	if err != nil {
		return fmt.Errorf("prepare the history %s: %w", path, err)
	}

	err = batch.Commit()
	if err != nil {
		return fmt.Errorf("prepare the history %s: %w", path, err)
	}

	return nil
}

// write runs change in a transaction, then drops what was last reported before kept.
func (s *Store) write(ctx context.Context, now time.Time, kept time.Duration, change func(*sql.Tx) error) error {
	batch, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return fmt.Errorf("write the history: %w", err)
	}

	defer func() { _ = batch.Rollback() }() //nolint:errcheck // After a commit there is nothing to roll back.

	err = change(batch)
	if err != nil {
		return err
	}

	oldest := now.Add(-kept).UnixNano()

	_, err = batch.ExecContext(ctx, "DELETE FROM findings WHERE reported < ?", oldest)
	if err == nil {
		_, err = batch.ExecContext(ctx, "DELETE FROM events WHERE at < ?", oldest)
	}

	if err == nil {
		err = batch.Commit()
	}

	if err != nil {
		return fmt.Errorf("write the history: %w", err)
	}

	return nil
}

// unixNano is the time in Unix nanoseconds, 0 for the zero time.
func unixNano(at time.Time) int64 {
	if at.IsZero() {
		return 0
	}

	return at.UnixNano()
}

// Keep records what a run of audit found at now in the history of cfg, unless it is disabled or nothing was
// found.
func Keep(ctx context.Context, cfg *config.Config, audit string, found []Finding, now time.Time) error {
	if cfg.Global.History.Disabled || len(found) == 0 {
		return nil
	}

	return using(ctx, Path(cfg), func(store *Store) error {
		return store.Record(ctx, audit, found, now, cfg.Global.History.Kept())
	})
}

// KeepEvents records events of the monitor at now in the history of cfg, unless it is disabled or there are
// none.
func KeepEvents(ctx context.Context, cfg *config.Config, events []Event, now time.Time) error {
	if cfg.Global.History.Disabled || len(events) == 0 {
		return nil
	}

	return using(ctx, Path(cfg), func(store *Store) error {
		return store.RecordEvents(ctx, events, now, cfg.Global.History.Kept())
	})
}

// using opens the history at path for use, and closes it.
func using(ctx context.Context, path string, use func(store *Store) error) error {
	store, err := Open(ctx, path)
	if err != nil {
		return err
	}

	err = use(store)

	return errors.Join(err, store.Close())
}
