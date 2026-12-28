package monitor

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/uniform"
)

// Parameters of monitor-events, and their bounds.
const (
	paramSince    = "since"
	paramOpen     = "open"
	paramAudit    = "audit"
	paramSeverity = "severity"
	paramLimit    = "limit"
	paramJSON     = "json"
	paramStrict   = "strict"
	defaultSince  = 24 * time.Hour
	leastSince    = time.Minute
	mostSince     = 365 * 24 * time.Hour
	defaultLimit  = 50
	mostLimit     = 500
	// latePeriods is how many periods may pass without the monitor saving its state before it is late.
	latePeriods = 2
	noValue     = "-"
	headAudit   = "AUDIT"
)

// Spec is the network function monitor-events, which shows what netbrida monitor keeps.
func Spec() *action.Spec { return (&history{now: time.Now}).spec() }

// history reads the state of the monitor, at a time tests set.
type history struct {
	now func() time.Time
}

func (h *history) spec() *action.Spec {
	param := func(name string, kind action.ParamType, description string) action.Param {
		return action.Param{Name: name, Description: description, Type: kind, Required: false}
	}

	return &action.Spec{
		Run: h.run, Kind: config.KindNetwork, Name: "monitor-events", Families: nil, Change: nil,
		Level: config.LevelRead,
		Summary: "Show what netbrida monitor keeps, read only: how the last run of each LAN audit went, the " +
			"problems still open and the latest events, newest first: problems opened, become more severe, " +
			"reminded and resolved, audits that failed and work again, and notices a channel could not deliver.",
		Params: []action.Param{
			param(paramSince, action.String, "How far back events go (default 24h, 1m to 8760h)."),
			param(paramOpen, action.Boolean, "Show the audits and the open problems, without events."),
			param(
				paramAudit,
				action.String,
				"Only this audit: "+auditChoice()+".",
			),
			param(paramSeverity, action.String, "Lowest severity of the problems shown: warning (default) or "+
				"alert. Failures and deliveries always show."),
			param(paramLimit, action.Integer, "Most events shown, newest first (default 50, at most 500)."),
			param(paramJSON, action.Boolean, "Print one JSON object instead of the tables."),
			param(paramStrict, action.Boolean, "Fail, after printing, with problems open, an audit failing, or "+
				"the monitor late or never run; the command line exits with status 3."),
		},
	}
}

// query is what a call asks to see.
type query struct {
	audit    string
	severity string
	since    time.Duration
	limit    int
	open     bool
}

func readQuery(args action.Args) (*query, error) {
	asked := &query{
		audit: args.String(paramAudit), severity: cmp.Or(args.String(paramSeverity), config.SeverityWarning),
		since: defaultSince, limit: defaultLimit, open: args.Bool(paramOpen),
	}

	if asked.audit != "" && !slices.Contains(audits(), asked.audit) {
		return nil, fmt.Errorf("%w: audit must be one of %s", action.ErrArguments, auditList())
	}

	if config.SeverityRank(asked.severity) == 0 {
		return nil, fmt.Errorf("%w: severity must be alert or warning", action.ErrArguments)
	}

	if args.Has(paramSince) {
		since, err := time.ParseDuration(args.String(paramSince))
		if err != nil || since < leastSince || since > mostSince {
			return nil, fmt.Errorf("%w: since must be a duration from %s to %s, such as 6h", action.ErrArguments,
				leastSince, mostSince)
		}

		asked.since = since
	}

	if args.Has(paramLimit) {
		asked.limit = args.Int(paramLimit)
		if asked.limit < 1 || asked.limit > mostLimit {
			return nil, fmt.Errorf("%w: limit must be from 1 to %d", action.ErrArguments, mostLimit)
		}
	}

	return asked, nil
}

// shows tells whether a problem or an event of audit, about found when it is about a problem, is asked for.
func (q *query) shows(audit string, found *finding) bool {
	if q.audit != "" && audit != q.audit {
		return false
	}

	return found == nil || config.SeverityRank(found.Severity) >= config.SeverityRank(q.severity)
}

// view is what monitor-events shows, and its JSON object.
type view struct {
	Updated time.Time `json:"updated,omitzero"`
	// Runs is the last run of each audit.
	Runs     map[string]*run     `json:"runs"`
	Channels map[string]delivery `json:"channels"`
	Notes    []string            `json:"notes"`
	Open     []*issue            `json:"open"`
	// Events are the newest first.
	Events       []event `json:"events"`
	EverySeconds float64 `json:"every_seconds"`
	// Late tells that the monitor has not saved its state for two periods: it may have stopped.
	Late bool `json:"late"`
}

// delivery is how the notices of a channel go.
type delivery struct {
	Error    string `json:"error,omitempty"`
	Waiting  int    `json:"waiting"`
	Dropped  int    `json:"dropped,omitempty"`
	Failures int    `json:"failures,omitempty"`
}

func (h *history) run(_ context.Context, req *action.Request) error {
	asked, err := readQuery(req.Args)
	if err != nil {
		return err
	}

	// The monitor replaces the file whole, so it is read without taking the lock the monitor holds, and fields
	// of a newer netbrida are skipped.
	path := filepath.Join(req.State(), stateFile)

	kept, err := loadState(path, false)
	if err != nil {
		return err
	}

	shown := h.choose(kept, asked, path)
	shown.hideUnread(req)

	if req.Args.Bool(paramJSON) {
		err = uniform.PrintJSON(req, shown)
	} else {
		err = printView(req, shown, asked)
	}

	if err != nil {
		return err
	}

	return shown.outcome(req.Args.Bool(paramStrict))
}

// choose takes from the state what the query asks for.
func (h *history) choose(kept *state, asked *query, path string) *view {
	now := h.now()
	every := time.Duration(kept.EverySeconds * float64(time.Second))
	shown := &view{
		Updated: kept.Updated, Runs: map[string]*run{}, Channels: map[string]delivery{}, Notes: []string{},
		Open: []*issue{}, Events: []event{}, EverySeconds: kept.EverySeconds,
		Late: every > 0 && now.Sub(kept.Updated) > latePeriods*every,
	}

	switch {
	case kept.Updated.IsZero():
		shown.Notes = append(shown.Notes, "netbrida monitor has not run: "+path+" does not exist yet")
	case shown.Late:
		shown.Notes = append(shown.Notes, "netbrida monitor last saved its state at "+uniform.LocalTime(kept.Updated)+
			", more than twice its period of "+every.String()+" ago: it may have stopped")
	}

	for name, last := range kept.Runs {
		if asked.shows(name, nil) {
			shown.Runs[name] = last
		}
	}

	for name, box := range kept.Channels {
		shown.Channels[name] = delivery{
			Error: box.Error, Waiting: len(box.Pending), Dropped: box.Dropped, Failures: box.Failures,
		}
	}

	for _, open := range kept.Open {
		if asked.shows(open.Audit, &open.Finding) {
			shown.Open = append(shown.Open, open)
		}
	}

	slices.SortStableFunc(shown.Open, func(left, right *issue) int {
		return cmp.Or(
			config.SeverityRank(right.Finding.Severity)-config.SeverityRank(left.Finding.Severity),
			left.Opened.Compare(right.Opened),
		)
	})

	if !asked.open {
		shown.events(kept.Events, asked, now)
	}

	return shown
}

// events keeps, newest first, the events since the query asks for, up to its limit.
func (v *view) events(all []event, asked *query, now time.Time) {
	since := now.Add(-asked.since)

	for index := len(all) - 1; index >= 0; index-- {
		item := &all[index]
		if item.At.Before(since) || !asked.shows(item.Audit, item.Finding) {
			continue
		}

		v.Events = append(v.Events, *item)
	}

	if extra := len(v.Events) - asked.limit; extra > 0 {
		v.Events = v.Events[:asked.limit]
		v.Notes = append(v.Notes, plural(extra, "older event")+" left out by limit")
	}
}

// hideUnread takes out the names of the devices the caller may not read: the monitor reads them all.
func (v *view) hideUnread(req *action.Request) {
	hide := req.HideUnread()
	hideFinding := func(found *finding) {
		found.Where, found.Detail, found.Problem = hide(found.Where), hide(found.Detail), hide(found.Problem)
	}

	for _, last := range v.Runs {
		last.Error = hide(last.Error)

		for _, texts := range [][]string{last.Notes, last.Unanswered} {
			for index := range texts {
				texts[index] = hide(texts[index])
			}
		}
	}

	for _, open := range v.Open {
		open.Problem = hide(open.Problem)
		hideFinding(&open.Finding)
	}

	for index := range v.Events {
		item := &v.Events[index]
		item.Problem, item.Detail = hide(item.Problem), hide(item.Detail)

		if item.Finding != nil {
			hideFinding(item.Finding)
		}
	}
}

// outcome is the error of a strict call: what needs a look, as the monitor would notify it.
func (v *view) outcome(strict bool) error {
	if !strict {
		return nil
	}

	failing := 0

	for _, last := range v.Runs {
		if last.Failures > 0 {
			failing++
		}
	}

	parts := []string{}

	if len(v.Open) > 0 {
		parts = append(parts, plural(len(v.Open), "open problem"))
	}

	if failing > 0 {
		parts = append(parts, plural(failing, "audit")+" failing")
	}

	switch {
	case v.Updated.IsZero():
		parts = append(parts, "the monitor has not run")
	case v.Late:
		parts = append(parts, "the monitor is late")
	}

	if len(parts) == 0 {
		return nil
	}

	return fmt.Errorf("%w: %s", action.ErrFindings, strings.Join(parts, ", "))
}

// printView writes the notes, the audits, the open problems, the events and the channels that wait.
func printView(req *action.Request, shown *view, asked *query) error {
	for _, note := range shown.Notes {
		req.Printf("%s", note)
	}

	for _, table := range []func(*action.Request, *view) error{printRuns, printOpen} {
		err := table(req, shown)
		if err != nil {
			return err
		}
	}

	if !asked.open {
		err := printEvents(req, shown.Events, asked.since)
		if err != nil {
			return err
		}
	}

	for _, name := range slices.Sorted(maps.Keys(shown.Channels)) {
		box := shown.Channels[name]
		if box.Waiting > 0 || box.Error != "" {
			req.Printf("%s: %s waiting%s", name, plural(box.Waiting, "notice"), failure(box.Error))
		}
	}

	return req.Err()
}

func failure(reason string) string {
	if reason == "" {
		return ""
	}

	return ", last delivery failed: " + reason
}

func printRuns(req *action.Request, shown *view) error {
	if len(shown.Runs) == 0 {
		return nil
	}

	rows := [][]string{{headAudit, "LAST RUN", "SECONDS", "RESULT"}}

	for _, name := range audits() {
		last := shown.Runs[name]
		if last == nil {
			continue
		}

		rows = append(rows, []string{
			name, uniform.LocalTime(last.Started), strconv.FormatFloat(last.Seconds, 'f', 0, 64), outcomeOf(last),
		})
	}

	return uniform.PrintTable(req, rows)
}

// outcomeOf tells how a run went.
func outcomeOf(last *run) string {
	if last.Failures > 0 {
		return "failed " + plural(last.Failures, "time") + " in a row: " + last.Error
	}

	result := plural(last.Alerts, "alert") + ", " + plural(last.Warnings, "warning")
	if len(last.Unanswered) > 0 {
		result += "; no answer from " + strings.Join(last.Unanswered, ", ")
	}

	return result
}

func printOpen(req *action.Request, shown *view) error {
	if len(shown.Open) == 0 {
		req.Printf("No open problems.")

		return nil
	}

	rows := [][]string{{"SEVERITY", headAudit, "KIND", "WHAT", "OPENED", "LAST SEEN", "NOTIFIED", "DETAIL"}}

	for _, open := range shown.Open {
		notified := noValue
		if !open.Notified.IsZero() {
			notified = uniform.LocalTime(open.Notified)
		}

		rows = append(rows, []string{
			open.Finding.Severity,
			open.Audit,
			open.Finding.Kind,
			cmp.Or(what(&open.Finding), noValue),
			uniform.LocalTime(
				open.Opened,
			),
			uniform.LocalTime(open.LastSeen),
			notified,
			cmp.Or(open.Finding.Detail, noValue),
		})
	}

	return uniform.PrintTable(req, rows)
}

func printEvents(req *action.Request, events []event, since time.Duration) error {
	if len(events) == 0 {
		req.Printf("No events in the last %s.", since)

		return nil
	}

	rows := [][]string{{"TIME", "EVENT", headAudit, "SEVERITY", "KIND", "WHAT", "DETAIL"}}

	for index := range events {
		item := &events[index]
		severity, kind, about, detail := noValue, noValue, item.Channel, item.Detail

		if item.Finding != nil {
			severity, kind, about = item.Finding.Severity, item.Finding.Kind, what(item.Finding)
			detail = cmp.Or(item.Detail, item.Finding.Detail)
		}

		rows = append(rows, []string{
			uniform.LocalTime(item.At), item.Type, cmp.Or(item.Audit, noValue), severity, kind, cmp.Or(about, noValue),
			cmp.Or(detail, noValue),
		})
	}

	return uniform.PrintTable(req, rows)
}
