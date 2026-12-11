package history

import (
	"context"
	"database/sql"
	"fmt"
	"math"
	"time"
)

// Filter is what a query asks for. Empty strings and the zero Until ask for anything; Severity is the lowest
// rank, 0 for info, 1 for warning and 2 for alert.
type Filter struct {
	Since, Until time.Time
	// IP and MAC match the address or MAC address of an entry, or the previous one it tells.
	IP, MAC, Kind, Audit string
	// Where matches part of the switch port or the device an entry names.
	Where    string
	Severity int
	Limit    int
}

// Entry is a finding as the history keeps it: from when to when it was seen, how many times it was reported
// and when last.
type Entry struct {
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	Reported  time.Time `json:"reported"`
	Audit     string    `json:"audit"`
	Problem   string    `json:"problem"`
	Severity  string    `json:"severity"`
	Kind      string    `json:"kind"`
	IP        string    `json:"ip,omitempty"`
	MAC       string    `json:"mac,omitempty"`
	Previous  string    `json:"previous,omitempty"`
	Interface string    `json:"interface,omitempty"`
	Where     string    `json:"where,omitempty"`
	Detail    string    `json:"detail,omitempty"`
	Reports   int       `json:"reports"`
}

// matches is the condition both queries share, on the parameters ?3 to ?8 that arguments gives.
const matches = `(?3 = '' OR ip = ?3 OR previous = ?3) AND (?4 = '' OR mac = ?4 OR previous = ?4) AND
	(?5 = '' OR kind = ?5) AND (?6 = '' OR audit = ?6) AND (?7 = '' OR instr(place, ?7) > 0) AND
	(CASE severity WHEN 'alert' THEN 2 WHEN 'warning' THEN 1 ELSE 0 END) >= ?8`

// arguments are the parameters of a query, ?1 to ?9.
func (f *Filter) arguments() []any {
	since, until := int64(math.MinInt64), int64(math.MaxInt64)
	if !f.Since.IsZero() {
		since = f.Since.UnixNano()
	}

	if !f.Until.IsZero() {
		until = f.Until.UnixNano()
	}

	return []any{since, until, f.IP, f.MAC, f.Kind, f.Audit, f.Where, f.Severity, f.Limit}
}

// Findings are the entries reported since Since that started by Until, the latest reported first.
func (s *Store) Findings(ctx context.Context, asked *Filter) ([]Entry, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT first_seen, last_seen, reported, audit, problem, severity, kind,
		ip, mac, previous, interface, place, detail, reports FROM findings
		WHERE reported >= ?1 AND first_seen <= ?2 AND `+matches+` ORDER BY reported DESC, id DESC LIMIT ?9`,
		asked.arguments()...)
	if err != nil {
		return nil, fmt.Errorf("read the history: %w", err)
	}

	defer func() { _ = rows.Close() }() //nolint:errcheck // Read only.

	entries := []Entry{}

	for rows.Next() {
		var (
			entry                 Entry
			first, last, reported int64
		)

		err = rows.Scan(&first, &last, &reported, &entry.Audit, &entry.Problem, &entry.Severity, &entry.Kind,
			&entry.IP, &entry.MAC, &entry.Previous, &entry.Interface, &entry.Where, &entry.Detail, &entry.Reports)
		if err != nil {
			return nil, fmt.Errorf("read the history: %w", err)
		}

		entry.FirstSeen, entry.LastSeen, entry.Reported = fromUnix(first), fromUnix(last), fromUnix(reported)
		entries = append(entries, entry)
	}

	return entries, finished(rows)
}

// Events are the events of the monitor from Since to Until, the latest first. Severity and the other fields of
// a finding leave out an event without one, such as an audit that failed, only when they ask for something.
func (s *Store) Events(ctx context.Context, asked *Filter) ([]Event, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT at, opened, type, audit, channel, problem, detail, found_at,
		severity, kind, ip, mac, previous, interface, place, found_detail FROM events
		WHERE at >= ?1 AND at <= ?2 AND (?6 = '' OR audit = ?6) AND
		(severity = '' AND ?3 = '' AND ?4 = '' AND ?5 = '' AND ?7 = '' AND ?8 = 0 OR `+matches+`)
		ORDER BY at DESC, id DESC LIMIT ?9`, asked.arguments()...)
	if err != nil {
		return nil, fmt.Errorf("read the history: %w", err)
	}

	defer func() { _ = rows.Close() }() //nolint:errcheck // Read only.

	events := []Event{}

	for rows.Next() {
		item, err := scanEvent(rows)
		if err != nil {
			return nil, err
		}

		events = append(events, item)
	}

	return events, finished(rows)
}

func scanEvent(rows *sql.Rows) (Event, error) {
	var (
		item                  Event
		found                 Finding
		when, opened, foundAt int64
	)

	err := rows.Scan(&when, &opened, &item.Type, &item.Audit, &item.Channel, &item.Problem, &item.Detail, &foundAt,
		&found.Severity, &found.Kind, &found.IP, &found.MAC, &found.Previous, &found.Interface, &found.Where,
		&found.Detail)
	if err != nil {
		return item, fmt.Errorf("read the history: %w", err)
	}

	item.At, item.Opened = fromUnix(when), fromUnix(opened)

	if found.Severity != "" {
		found.Problem, found.At = item.Problem, fromUnix(foundAt)
		item.Finding = &found
	}

	return item, nil
}

func finished(rows *sql.Rows) error {
	err := rows.Err()
	if err != nil {
		return fmt.Errorf("read the history: %w", err)
	}

	return nil
}

// fromUnix is the time of Unix nanoseconds, the zero time for 0.
func fromUnix(nanoseconds int64) time.Time {
	if nanoseconds == 0 {
		return time.Time{}
	}

	return time.Unix(0, nanoseconds).UTC()
}
