package history

import (
	"context"
	"database/sql"
	"fmt"
	"time"
)

// Filter is what a query asks for. Empty strings ask for anything; Severity is the lowest rank, 0 for info, 1 for
// warning and 2 for alert.
type Filter struct {
	Since, Until time.Time
	// IP and MAC match the address or MAC address of an entry, or the previous one it tells.
	IP, MAC, Kind, Audit string
	// A restricted reader checks the visible part of each matching place before it counts towards Limit.
	matchPlace func(string) bool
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

// matches is the condition both queries share, on the parameters ?3 to ?8 that arguments gives. A link-local address
// may be kept with its interface, as in fe80::1%eth0.
const matches = `(?3 = '' OR ip = ?3 OR previous = ?3 OR instr(ip, ?3 || '%') = 1) AND
	(?4 = '' OR mac = ?4 OR previous = ?4) AND
	(?5 = '' OR kind = ?5) AND (?6 = '' OR audit = ?6) AND (?7 = '' OR instr(place, ?7) > 0) AND
	(CASE severity WHEN 'alert' THEN 2 WHEN 'warning' THEN 1 ELSE 0 END) >= ?8`

// arguments are the parameters of a query, ?1 to ?9.
func (f *Filter) arguments() []any {
	limit := f.Limit
	if f.matchPlace != nil && limit > 0 {
		limit = -1 // SQLite cannot tell which device names the caller may read.
	}

	return []any{
		f.Since.UnixNano(), f.Until.UnixNano(), f.IP, f.MAC, f.Kind, f.Audit, f.Where, f.Severity, limit,
	}
}

// Findings are the entries reported since Since that started by Until, the latest reported first.
func (s *Store) Findings(ctx context.Context, asked *Filter) ([]Entry, error) {
	return s.query(ctx, asked, `SELECT first_seen, last_seen, reported, audit, problem, severity, kind,
		ip, mac, previous, interface, place, detail, reports FROM findings
		WHERE reported >= ?1 AND first_seen <= ?2 AND `+matches+` ORDER BY reported DESC, id DESC LIMIT ?9`,
		scanEntry, func(item *Entry) string { return item.Where })
}

func scanEntry(rows *sql.Rows) (Entry, error) {
	var (
		entry                 Entry
		first, last, reported int64
	)

	err := rows.Scan(&first, &last, &reported, &entry.Audit, &entry.Problem, &entry.Severity, &entry.Kind,
		&entry.IP, &entry.MAC, &entry.Previous, &entry.Interface, &entry.Where, &entry.Detail, &entry.Reports)
	if err != nil {
		return entry, fmt.Errorf("read the history: %w", err)
	}

	entry.FirstSeen, entry.LastSeen, entry.Reported = fromUnix(first), fromUnix(last), fromUnix(reported)

	return entry, nil
}

// Events are the events of the monitor from Since to Until, the latest first. Events without a finding
// have empty fields and rank zero, so the same filters apply to them.
func (s *Store) Events(ctx context.Context, asked *Filter) ([]Event, error) {
	return s.query(ctx, asked, `SELECT at, opened, type, audit, channel, problem, detail, found_at,
		severity, kind, ip, mac, previous, interface, place, found_detail FROM events
		WHERE at >= ?1 AND at <= ?2 AND `+matches+` ORDER BY at DESC, id DESC LIMIT ?9`,
		scanEvent, func(item *Event) string { return item.found().Where })
}

func (s *Store) query[T any](ctx context.Context, asked *Filter, statement string,
	scan func(*sql.Rows) (T, error), place func(*T) string,
) ([]T, error) {
	rows, err := s.db.QueryContext(ctx, statement, asked.arguments()...)
	if err != nil {
		return nil, fmt.Errorf("read the history: %w", err)
	}

	defer func() { _ = rows.Close() }() //nolint:errcheck // Read only.

	items := []T{}

	for rows.Next() {
		item, scanErr := scan(rows)
		if scanErr != nil {
			return nil, scanErr
		}

		if asked.matchPlace != nil && !asked.matchPlace(place(&item)) {
			continue
		}

		items = append(items, item)
		if len(items) == asked.Limit {
			break
		}
	}

	err = rows.Err()
	if err != nil {
		return items, fmt.Errorf("read the history: %w", err)
	}

	return items, nil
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

// fromUnix is the time of Unix nanoseconds, the zero time for 0.
func fromUnix(nanoseconds int64) time.Time {
	if nanoseconds == 0 {
		return time.Time{}
	}

	return time.Unix(0, nanoseconds).UTC()
}
