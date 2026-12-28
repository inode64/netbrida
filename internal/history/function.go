package history

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"math"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/uniform"
)

// Parameters of the history function, and their bounds.
const (
	paramSince    = "since"
	paramUntil    = "until"
	paramIP       = "ip"
	paramMAC      = "mac"
	paramKind     = "kind"
	paramAudit    = "audit"
	paramWhere    = "where"
	paramSeverity = "severity"
	paramEvents   = "events"
	paramLimit    = "limit"
	paramJSON     = "json"
	defaultSince  = 24 * time.Hour
	defaultLimit  = 100
	mostLimit     = 10000
	noValue       = "-"
	severityInfo  = "info"
)

// Spec is the network function history, which reads the database of the history.
func Spec() *action.Spec { return (&reader{now: time.Now}).spec() }

// reader reads the history, at a time tests set.
type reader struct {
	now func() time.Time
}

func (r *reader) spec() *action.Spec {
	param := func(name string, kind action.ParamType, description string) action.Param {
		return action.Param{Name: name, Description: description, Type: kind, Required: false}
	}
	when := "a duration back from now, such as 6h, or a date and local time, such as 2026-12-01 or " +
		"\"2026-12-01 08:00\""

	return &action.Spec{
		Run: r.run, Kind: config.KindNetwork, Name: "history", Families: nil, Change: nil, Level: config.LevelRead,
		Summary: "Search the history, read only: what the LAN audits found wherever they ran, the command line, " +
			"an MCP client or netbrida monitor, alerts, warnings and changes such as a new pairing of an address " +
			"and a MAC address, kept in the SQLite database of global.history for its retention, 365 days by " +
			"default; with events, what netbrida monitor did: problems opened, become more severe, reminded and " +
			"resolved, audits that failed and work again, and notices a channel could not deliver. A finding " +
			"reported again within a day of its last report is one entry, with when it was first and last seen " +
			"and how many times it was reported; the latest reported first.",
		Params: []action.Param{
			param(paramSince, action.String, "From when: "+when+" (default 24h before until)."),
			param(paramUntil, action.String, "Until when, in the same forms (default now)."),
			param(paramIP, action.String, "Only this IP address, as the address or the previous one of an entry."),
			param(paramMAC, action.String, "Only this MAC address, as the MAC address or the previous one."),
			param(paramKind, action.String, "Only this kind of finding, such as changed or new-station."),
			param(paramAudit, action.String, "Only what this audit found, such as arp-audit."),
			param(paramWhere, action.String, "Only entries whose switch port or device holds this text, such "+
				"as a switch name."),
			param(paramSeverity, action.String, "Lowest severity shown: info (default), warning or alert."),
			param(paramEvents, action.Boolean, "Show the events of netbrida monitor instead of the findings."),
			param(paramLimit, action.Integer, "Most entries shown, the latest first (default 100, at most 10000)."),
			param(paramJSON, action.Boolean, "Print one JSON object instead of the table."),
		},
	}
}

// report is the JSON object of the history function.
type report struct {
	Findings *[]Entry `json:"findings,omitempty"`
	Events   *[]Event `json:"events,omitempty"`
	Database string   `json:"database"`
	Notes    []string `json:"notes"`
}

func (r *reader) run(ctx context.Context, req *action.Request) error {
	asked, err := r.filter(req.Args)
	if err != nil {
		return err
	}

	limit := asked.Limit
	if asked.Where != "" {
		asked.Limit = -1 // only takes entries out afterwards: the limit counts those that stay.
	}

	path := Path(req.Config)
	found := &report{Findings: nil, Events: nil, Database: path, Notes: []string{}}

	err = read(ctx, path, func(store *Store) error {
		if req.Args.Bool(paramEvents) {
			events, eventsErr := store.Events(ctx, asked)
			found.Events = &events

			return eventsErr
		}

		entries, entriesErr := store.Findings(ctx, asked)
		found.Findings = &entries

		return entriesErr
	})

	switch {
	case errors.Is(err, fs.ErrNotExist):
		found.Notes = append(found.Notes, "there is no history yet at "+path+": the LAN audits create it when "+
			"they find something")
	case err != nil:
		return err
	}

	if req.Config.Global.History.Disabled {
		found.Notes = append(found.Notes, "global.history.disabled is set: nothing new is recorded")
	}

	found.hideUnread(req)
	found.only(asked.Where, limit)

	return printReport(req, found)
}

// only leaves out what the filter by place found by the name of a device the caller may not read: the entry would tell
// that the text asked for is in that name. Of the rest it keeps limit.
func (r *report) only(where string, limit int) {
	if r.Findings != nil {
		*r.Findings = slices.DeleteFunc(*r.Findings, func(item Entry) bool {
			return !strings.Contains(item.Where, where)
		})
		*r.Findings = (*r.Findings)[:min(limit, len(*r.Findings))]
	}

	if r.Events != nil {
		*r.Events = slices.DeleteFunc(*r.Events, func(item Event) bool {
			return !strings.Contains(item.found().Where, where)
		})
		*r.Events = (*r.Events)[:min(limit, len(*r.Events))]
	}
}

// hideUnread takes out the names of the devices the caller may not read, which runs with more access recorded.
func (r *report) hideUnread(req *action.Request) {
	hide := req.HideUnread()

	if r.Findings != nil {
		for index := range *r.Findings {
			item := &(*r.Findings)[index]
			item.Previous, item.Where = hide(item.Previous), hide(item.Where)
			item.Detail, item.Problem = hide(item.Detail), hide(item.Problem)
		}
	}

	if r.Events != nil {
		for index := range *r.Events {
			(*r.Events)[index].Rewrite(hide)
		}
	}
}

// read opens the history at path, if there is one, for use, and closes it. Reading never creates it.
func read(ctx context.Context, path string, use func(store *Store) error) error {
	_, err := os.Stat(path)
	if err != nil {
		return fmt.Errorf("history: %w", err)
	}

	store, err := connect(ctx, path, true)
	if err != nil {
		return err
	}

	return errors.Join(use(store), store.Close())
}

// filter reads the parameters of a call.
func (r *reader) filter(args action.Args) (*Filter, error) {
	now := r.now()
	asked := &Filter{
		Since: time.Time{}, Until: now, IP: "", MAC: "", Kind: args.String(paramKind),
		Audit: args.String(paramAudit), Where: args.String(paramWhere), Severity: 0, Limit: defaultLimit,
	}

	var err error

	if args.Has(paramUntil) {
		asked.Until, err = moment(args.String(paramUntil), now, paramUntil)
	}

	// Without since, the day before until: an until further back than a day asks for that day, not an error.
	asked.Since = asked.Until.Add(-defaultSince)
	if err == nil && args.Has(paramSince) {
		asked.Since, err = moment(args.String(paramSince), now, paramSince)
	}

	if err == nil {
		err = asked.addresses(args)
	}

	if err == nil {
		err = asked.bounds(args)
	}

	if err != nil {
		return nil, err
	}

	return asked, nil
}

// addresses reads the ip and mac parameters, in the form the history keeps them.
func (f *Filter) addresses(args action.Args) error {
	if args.Has(paramIP) {
		addr, err := netip.ParseAddr(args.String(paramIP))
		if err != nil {
			return fmt.Errorf("%w: ip %q is not an IP address", action.ErrArguments, args.String(paramIP))
		}

		f.IP = addr.String()
	}

	if args.Has(paramMAC) {
		mac, valid := config.EthernetMAC(args.String(paramMAC))
		if !valid {
			return fmt.Errorf("%w: mac %q is not a MAC address", action.ErrArguments, args.String(paramMAC))
		}

		f.MAC = mac
	}

	return nil
}

// bounds checks the severity, limit and time range.
func (f *Filter) bounds(args action.Args) error {
	severity := cmp.Or(args.String(paramSeverity), severityInfo)
	if severity != severityInfo && config.SeverityRank(severity) == 0 {
		return fmt.Errorf("%w: severity must be info, warning or alert", action.ErrArguments)
	}

	f.Severity = config.SeverityRank(severity)

	if args.Has(paramLimit) {
		f.Limit = args.Int(paramLimit)
		if f.Limit < 1 || f.Limit > mostLimit {
			return fmt.Errorf("%w: limit must be from 1 to %d", action.ErrArguments, mostLimit)
		}
	}

	if f.Until.Before(f.Since) {
		return fmt.Errorf("%w: until is before since", action.ErrArguments)
	}

	// UnixNano wraps dates outside the range of SQLite's signed 64-bit timestamps.
	if f.Since.Before(time.Unix(0, math.MinInt64)) || f.Until.After(time.Unix(0, math.MaxInt64)) {
		return fmt.Errorf("%w: time range outside the dates the history can store", action.ErrArguments)
	}

	return nil
}

// moment reads a time as a duration back from now or a date and local time.
func moment(text string, now time.Time, name string) (time.Time, error) {
	back, err := time.ParseDuration(text)
	if err == nil && back >= 0 {
		return now.Add(-back), nil
	}

	for _, layout := range []string{time.RFC3339, time.DateTime, "2006-01-02 15:04", time.DateOnly} {
		//nolint:gosmopolitan // Operators give times in the zone of this host, as the tables show them.
		at, err := time.ParseInLocation(layout, text, time.Local)
		if err == nil {
			return at, nil
		}
	}

	return time.Time{}, fmt.Errorf("%w: %s %q is neither a duration such as 6h nor a date such as 2026-12-01 "+
		"or \"2026-12-01 08:00\"", action.ErrArguments, name, text)
}

func printReport(req *action.Request, found *report) error {
	if req.Args.Bool(paramJSON) {
		return uniform.PrintJSON(req, found)
	}

	for _, note := range found.Notes {
		req.Printf("%s", note)
	}

	if found.Events != nil {
		return printEvents(req, *found.Events)
	}

	if found.Findings != nil {
		return printEntries(req, *found.Findings)
	}

	return req.Err()
}

func printEntries(req *action.Request, entries []Entry) error {
	if len(entries) == 0 {
		req.Printf("no entry")

		return req.Err()
	}

	rows := make([][]string, 0, 1+len(entries))
	rows = append(rows, []string{
		"FIRST SEEN", "LAST SEEN", "REPORTS", "SEVERITY", "KIND", "IP", "MAC", "PREVIOUS", "WHERE", "AUDIT", "DETAIL",
	})

	for index := range entries {
		item := &entries[index]
		rows = append(rows, []string{
			uniform.LocalTime(item.FirstSeen), uniform.LocalTime(item.LastSeen), strconv.Itoa(item.Reports),
			item.Severity, item.Kind, cmp.Or(item.IP, noValue), cmp.Or(item.MAC, noValue),
			cmp.Or(item.Previous, noValue), cmp.Or(item.Where, noValue), item.Audit, cmp.Or(item.Detail, noValue),
		})
	}

	return uniform.PrintTable(req, rows)
}

func printEvents(req *action.Request, events []Event) error {
	if len(events) == 0 {
		req.Printf("no event")

		return req.Err()
	}

	rows := make([][]string, 0, 1+len(events))
	rows = append(rows, []string{"AT", "TYPE", "AUDIT", "SEVERITY", "KIND", "IP", "MAC", "WHERE", "DETAIL"})

	for index := range events {
		item := &events[index]
		found := item.found()

		rows = append(rows, []string{
			uniform.LocalTime(item.At), item.Type, cmp.Or(item.Audit, item.Channel, noValue),
			cmp.Or(found.Severity, noValue), cmp.Or(found.Kind, noValue), cmp.Or(found.IP, noValue),
			cmp.Or(found.MAC, noValue), cmp.Or(found.Where, noValue), cmp.Or(item.Detail, found.Detail, noValue),
		})
	}

	return uniform.PrintTable(req, rows)
}
