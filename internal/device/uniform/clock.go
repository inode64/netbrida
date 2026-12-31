package uniform

import (
	"context"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/transport/web"
)

// Clock is the name of the function that compares the device clock with this host's.
const Clock = "clock"

// ErrNoClock reports a device answer without one clear date and time.
var ErrNoClock = errors.New("no clear date and time in the answer")

// Answer is what the device answered about its clock.
type Answer struct {
	// Time is the device time. When the device gives no UTC offset it holds the wall clock of the device in
	// Unzoned, and is compared with the wall clock of this host, which is how it reads in logs taken next to
	// this host's.
	Time time.Time
	// Shown is the part of the answer the time was read from, for the operator to check.
	Shown string
	// Note explains a guess, such as the order of day and month.
	Note string
	// Zoned tells whether the device gave its UTC offset.
	Zoned bool
}

// Reading is one look at the device clock: its answer and when this host asked.
type Reading struct {
	// Rule is how the time zone and summer time of the device compare with those its time function sets; nil
	// where the family does not read them.
	Rule *Rule
	// Before and After are this host's clock just before asking and once the answer arrived.
	Before, After time.Time
	Answer        Answer
}

// Drift is the device clock minus this host's.
func (r *Reading) Drift() time.Duration { return clockDrift(&r.Answer, r.host()).Round(time.Second) }

// host is this host's clock when the device answered: the middle of the request.
func (r *Reading) host() time.Time {
	return r.Before.Add(r.After.Sub(r.Before) / 2).In(HostZone()) //nolint:mnd // The middle.
}

// CentralEuropean is the time zone and summer time the time functions set, as their descriptions give it.
const CentralEuropean = "Central European time (UTC+01:00) with summer time from the last Sunday of March to " +
	"the last Sunday of October"

// Rule is how the time zone and summer time a device is set to compare with CentralEuropean, which its time
// function sets. A clock on time says nothing of them until summer time starts or ends.
type Rule struct {
	// Err is why they could not be read; the clock reading stands without them.
	Err error
	// Differs lists each setting that differs from the one the time function gives it; empty when none does.
	Differs []string
}

// CompareRule compares the settings the device gave, by name, with want: each setting as the device names it
// and the value the time function sets, in the order to report them. One the device did not give differs.
func CompareRule(want web.Form, have map[string]string) Rule {
	rule := Rule{Err: nil, Differs: nil}

	for _, setting := range want {
		value, found := have[setting.Name]
		if !found {
			value = "missing"
		}

		if value != setting.Value {
			rule.Differs = append(rule.Differs, fmt.Sprintf("%s is %s, not %s", setting.Name, value, setting.Value))
		}
	}

	return rule
}

// ReadRule adds to reading how the time zone and summer time of the device compare with those its time function
// sets. It runs after ReadClock, so its requests stay out of the margin of the clock, and keeps a failure in the
// rule instead of returning it: the clock was read.
func ReadRule(ctx context.Context, reading *Reading, read func(context.Context) (Rule, error)) {
	rule, err := read(ctx)
	if err != nil {
		rule = Rule{Err: err, Differs: nil}
	}

	reading.Rule = &rule
}

// HostZone is this host's time zone, the one a device that gives no UTC offset is compared in.
func HostZone() *time.Location {
	return time.Local //nolint:gosmopolitan // The drift is measured against this host's own clock and zone.
}

// Unzoned is the location of a time a device gives without a UTC offset, whose fields are its wall clock. In
// a zone with summer time an hour repeats when it ends, and one does not exist when it starts: a device on
// time could read an hour off, and one without summer time could not be read at all.
func Unzoned() *time.Location { return time.UTC }

// wall is the date and time moment reads in its own location, in Unzoned.
func wall(moment time.Time) time.Time {
	return time.Date(moment.Year(), moment.Month(), moment.Day(), moment.Hour(), moment.Minute(), moment.Second(),
		moment.Nanosecond(), Unzoned())
}

// clockDrift is the device clock minus host, this host's clock in its zone: by wall clock when the device
// gives no UTC offset.
func clockDrift(answer *Answer, host time.Time) time.Duration {
	if answer.Zoned {
		return answer.Time.Sub(host)
	}

	return wall(answer.Time).Sub(wall(host))
}

// ClockSpec reads the device clock and its difference from this host's.
func ClockSpec(kind config.Kind, families []string, note string, run Run) *action.Spec {
	return spec(kind, Clock, "Read the device clock and compare it with this host's, read only, to know how "+
		"far its log times are from this host's before correlating them. Shows the device time, the answer it "+
		"was read from, this host's time and the difference, with the margin of the request (the device "+
		"answers in whole seconds). A device that gives no UTC offset is compared as local time of this host. "+
		"Where the family reads them, the rule line tells whether the time zone and summer time are the "+
		"Central European ones its time function sets, which a clock on time does not show until summer time "+
		"starts or ends."+note, config.LevelRead, nil, families, run)
}

// ChangeUnlessShow is the access a function with a state argument needs: reading with show or no state,
// level for any other state.
func ChangeUnlessShow(level config.Level) *action.Change {
	return &action.Change{Level: level, Asked: func(args action.Args) bool {
		state := args.String(ParamState)

		return state != "" && state != StateShow
	}}
}

// ReadClock times read, which asks the device for its clock, and adds when this host asked.
func ReadClock(ctx context.Context, read func(context.Context) (Answer, error)) (Reading, error) {
	before := time.Now()

	answer, err := read(ctx)
	if err != nil {
		return Reading{}, err
	}

	return Reading{Rule: nil, Before: before, After: time.Now(), Answer: answer}, nil
}

// PrintClock writes the device time, this host's and their difference.
func PrintClock(req *action.Request, reading *Reading) {
	answer := reading.Answer
	host := reading.host()
	// The device shows whole seconds and the answer came at some moment of the request.
	margin := (reading.After.Sub(reading.Before)/2 + time.Second).Round(time.Second)
	drift := reading.Drift()

	device := answer.Time.Format(time.DateTime + " -07:00")
	if !answer.Zoned {
		device = answer.Time.Format(time.DateTime) + " (no UTC offset given: taken as this host's local time)"
	}

	req.Printf("device: %s", device)

	if answer.Shown != "" {
		req.Printf("shown:  %s", answer.Shown)
	}

	if answer.Note != "" {
		req.Printf("note:   %s", answer.Note)
	}

	req.Printf("host:   %s", host.Format(time.DateTime+" -07:00 MST"))

	switch {
	case drift.Abs() <= margin:
		req.Printf("drift:  none beyond the margin (±%s)", margin)
	case drift > 0:
		req.Printf("drift:  device %s ahead of this host (±%s)", drift, margin)
	default:
		req.Printf("drift:  device %s behind this host (±%s)", -drift, margin)
	}

	printRule(req, reading.Rule)

	if !answer.Zoned {
		return
	}

	_, deviceOffset := answer.Time.Zone()
	_, hostOffset := host.Zone()

	if deviceOffset != hostOffset {
		wall := drift + time.Duration(deviceOffset-hostOffset)*time.Second
		req.Printf("zone:   the device is on UTC%s and this host on UTC%s: its local times differ from this "+
			"host's by %s", answer.Time.Format("-07:00"), host.Format("-07:00"), Signed(wall))
	}
}

// Texts of the rule line PrintClock writes.
const (
	ruleFollowed = "Central European time with its summer time"
	ruleNot      = "not "
	ruleUnread   = "not read: "
)

// printRule writes the rule line, when the family read the rule.
func printRule(req *action.Request, rule *Rule) {
	switch {
	case rule == nil:
	case rule.Err != nil:
		req.Printf("rule:   %s%v", ruleUnread, rule.Err)
	case len(rule.Differs) > 0:
		req.Printf("rule:   %s%s: %s", ruleNot, ruleFollowed, strings.Join(rule.Differs, "; "))
	default:
		req.Printf("rule:   %s", ruleFollowed)
	}
}

// ruleLine is the rule line PrintClock writes, when the family read the rule.
var ruleLine = regexp.MustCompile(`(?m)^rule:\s+(` + ruleNot + `)?` + ruleFollowed)

// RuleDiffers reads the output of a clock function: first whether the time zone and summer time of the device
// differ from those its time function sets, then whether the output tells.
func RuleDiffers(output string) (bool, bool) {
	match := ruleLine.FindStringSubmatch(output)
	if match == nil {
		return false, false
	}

	return match[1] != "", true
}

// unreadLine is the rule line PrintClock writes when the family reads the rule and this time could not.
var unreadLine = regexp.MustCompile(`(?m)^rule:\s+` + ruleUnread)

// RuleUnread tells from the output of a clock function whether the device did not give a rule its family reads.
func RuleUnread(output string) bool { return unreadLine.MatchString(output) }

// driftLine is the drift line PrintClock writes.
var driftLine = regexp.MustCompile(`(?m)^drift:\s+(?:none beyond the margin|device (\S+) (ahead of|behind) this host)`)

// Drift reads the output of a clock function: the device clock minus this host's, zero within the margin of
// the request.
func Drift(output string) (time.Duration, error) {
	match := driftLine.FindStringSubmatch(output)
	if match == nil {
		return 0, fmt.Errorf("%w: no drift line in %q", ErrNoClock, brief(output))
	}

	if match[1] == "" {
		return 0, nil
	}

	drift, err := time.ParseDuration(match[1])
	if err != nil {
		return 0, fmt.Errorf("%w: drift %q: %w", ErrNoClock, match[1], err)
	}

	if match[2] == "behind" {
		return -drift, nil
	}

	return drift, nil
}

// Signed shows a drift with its sign: + when the device is ahead of this host.
func Signed(value time.Duration) string {
	if value < 0 {
		return "-" + (-value).String()
	}

	return "+" + value.String()
}

var (
	// clockTime also reads minutes and seconds without a leading zero, as FS switches write them.
	clockTime = regexp.MustCompile(
		`(?:^|[^\d:])(\d{1,2}):(\d{1,2}):(\d{1,2})(?:\.\d+)?(Z|[+-]\d{2}:?\d{2})?(?:[^\d:]|$)`,
	)
	yearFirst = regexp.MustCompile(`(?:^|\D)(\d{4})[-/.](\d{1,2})[-/.](\d{1,2})(?:\D|$)`)
	yearLast  = regexp.MustCompile(`(?:^|[^\d:])(\d{1,2})[-/.](\d{1,2})[-/.](\d{4})(?:\D|$)`)
	dayMonth  = regexp.MustCompile(`(?i)(?:^|[^\d])(\d{1,2})[ -]+(` + monthNames + `)[a-z]*\.?[ ,-]+(\d{4})(?:[^\d]|$)`)
	// monthDay also reads the ctime layout, such as "Sat Dec  5 10:22:33 CET 2026".
	monthDay = regexp.MustCompile(`(?i)\b(` + monthNames + `)[a-z]*\.?[ -]+(\d{1,2})(?:st|nd|rd|th)?,?[ -]+` +
		`(?:\d{1,2}:\d{2}:\d{2}(?:[ ]+[A-Z]{2,5})?[ ]+)?(\d{4})(?:[^\d]|$)`)
	currentLine = regexp.MustCompile(`(?i)current|system time|local time`)
)

const monthNames = "jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec"

// FindClock reads the date and time of a device answer, such as the output of show clock. When several lines
// carry one, only the one that names the current time counts, so a boot or last synchronization time is not
// taken for the clock. A date with day and month in an order it does not tell is read as the nearer to near.
func FindClock(text string, near time.Time) (Answer, error) {
	var found, current []Answer

	for line := range strings.Lines(text) {
		line = strings.TrimSpace(line)

		answer := lineClock(line, near)
		if answer == nil {
			continue
		}

		found = append(found, *answer)

		if currentLine.MatchString(line) {
			current = append(current, *answer)
		}
	}

	switch {
	case len(found) == 1:
		return found[0], nil
	case len(current) == 1:
		return current[0], nil
	case len(found) == 0:
		return Answer{}, fmt.Errorf("%w: %s", ErrNoClock, brief(text))
	default:
		shown := make([]string, 0, len(found))
		for _, answer := range found {
			shown = append(shown, answer.Shown)
		}

		return Answer{}, fmt.Errorf("%w: several times and none marked current: %s", ErrNoClock,
			strings.Join(shown, " | "))
	}
}

// lineClock reads a line that holds one time and one date; nil when it holds none.
func lineClock(line string, near time.Time) *Answer {
	clock := clockTime.FindStringSubmatch(line)
	if clock == nil {
		return nil
	}

	location, zoned := Unzoned(), false

	if clock[4] != "" {
		offset, ok := parseOffset(clock[4])
		if !ok {
			return nil
		}

		location, zoned = time.FixedZone("", offset), true
	}

	hour, minute, second := number(clock[1]), number(clock[2]), number(clock[3])

	dates, note := lineDates(line, near)
	for _, date := range dates {
		value, ok := Date(date[0], date[1], date[2], hour, minute, second, location)
		if ok {
			return &Answer{Time: value, Shown: line, Note: note, Zoned: zoned}
		}
	}

	return nil
}

// lineDates returns the year, month and day the line may mean, the likelier first, and a note when the order
// of day and month is a guess.
func lineDates(line string, near time.Time) ([][3]int, string) {
	if match := yearFirst.FindStringSubmatch(line); match != nil {
		return [][3]int{{number(match[1]), number(match[2]), number(match[3])}}, ""
	}

	if match := dayMonth.FindStringSubmatch(line); match != nil {
		return [][3]int{{number(match[3]), month(match[2]), number(match[1])}}, ""
	}

	if match := monthDay.FindStringSubmatch(line); match != nil {
		return [][3]int{{number(match[3]), month(match[1]), number(match[2])}}, ""
	}

	match := yearLast.FindStringSubmatch(line)
	if match == nil {
		return nil, ""
	}

	first, second, year := number(match[1]), number(match[2]), number(match[3])

	switch {
	case first > 12 || first == second:
		return [][3]int{{year, second, first}}, ""
	case second > 12: //nolint:mnd // A month is at most 12.
		return [][3]int{{year, first, second}}, ""
	}

	dayFirst, monthFirst := [3]int{year, second, first}, [3]int{year, first, second}

	if distance(monthFirst, near) < distance(dayFirst, near) {
		return [][3]int{monthFirst}, "the device does not tell the order of day and month: read as " +
			"month/day/year, the nearer to this host's date"
	}

	return [][3]int{dayFirst}, "the device does not tell the order of day and month: read as day/month/year, " +
		"the nearer to this host's date"
}

func distance(date [3]int, near time.Time) time.Duration {
	value, ok := Date(date[0], date[1], date[2], 0, 0, 0, Unzoned())
	if !ok {
		return time.Duration(math.MaxInt64)
	}

	return value.Sub(wall(near.In(HostZone()))).Abs()
}

// Date builds a time from fields a device showed, refusing those that are not a real date and time.
func Date(year, month, day, hour, minute, second int, location *time.Location) (time.Time, bool) {
	value := time.Date(year, time.Month(month), day, hour, minute, second, 0, location)

	valid := value.Year() == year && int(value.Month()) == month && value.Day() == day &&
		value.Hour() == hour && value.Minute() == minute && value.Second() == second

	return value, valid
}

func parseOffset(text string) (int, bool) {
	if text == "Z" {
		return 0, true
	}

	digits := strings.ReplaceAll(text[1:], ":", "")
	if len(digits) != 4 { //nolint:mnd // HHMM.
		return 0, false
	}

	const (
		minutesPerHour = 60
		minOffset      = -12 * secondsPerHour
		maxOffset      = 14 * secondsPerHour
	)

	hours, minutes := number(digits[:2]), number(digits[2:])
	if minutes >= minutesPerHour {
		return 0, false
	}

	offset := hours*secondsPerHour + minutes*secondsPerMin
	if text[0] == '-' {
		offset = -offset
	}

	return offset, offset >= minOffset && offset <= maxOffset
}

// number converts digits the expressions above matched; they never fail.
func number(text string) int {
	value, _ := strconv.Atoi(text) //nolint:errcheck // Only digits reach here.

	return value
}

func month(name string) int {
	// "jan|" is four characters.
	return strings.Index(monthNames, strings.ToLower(name[:3]))/4 + 1
}

// brief is the start of an answer on one line, for errors.
func brief(text string) string {
	const limit = 200

	text = strings.Join(strings.Fields(text), " ")
	if len(text) > limit {
		return text[:limit] + "..."
	}

	return text
}
