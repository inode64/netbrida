package monitor

import (
	"strconv"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/notify"
)

// mostLines is how many notices one message lists; the history keeps them all.
const mostLines = 20

// compose writes one message with the notices waiting for a channel.
func compose(host string, box *channel) *notify.Message {
	lines := make([]string, 0, mostLines+4) //nolint:mnd // The lines after the notices.

	for index := range box.Pending {
		if index == mostLines {
			lines = append(lines, "... and "+strconv.Itoa(len(box.Pending)-mostLines)+" more")

			break
		}

		lines = append(lines, describe(&box.Pending[index]))
	}

	if box.Dropped > 0 {
		lines = append(lines, plural(box.Dropped, "older notice")+" dropped while this channel could not deliver")
	}

	lines = append(lines, "", "netbrida net monitor-events on "+host+" shows the history.")

	return &notify.Message{Subject: "netbrida " + host + ": " + summary(box.Pending), Body: strings.Join(lines, "\n")}
}

// What the notices of a message tell, which its subject counts.
const (
	countNewAlert = iota
	countNewWarning
	countStillOpen
	countResolved
	countFailed
	countRecovered
	countKinds
)

// summary counts the notices by what they tell, for the subject.
func summary(pending []event) string {
	forms := [countKinds][2]string{
		{"new alert", "new alerts"},
		{"new warning", "new warnings"},
		{"still open", "still open"},
		{"resolved", "resolved"},
		{"audit failed", "audits failed"},
		{"audit recovered", "audits recovered"},
	}
	counts := [countKinds]int{}

	for index := range pending {
		counts[category(&pending[index])]++
	}

	parts := []string{}

	for index, count := range counts {
		if count > 0 {
			parts = append(parts, strconv.Itoa(count)+" "+forms[index][min(count-1, 1)])
		}
	}

	return strings.Join(parts, ", ")
}

// category tells what a notice tells.
func category(item *event) int {
	switch item.Type {
	case eventOpened, eventEscalated:
		if item.Finding != nil && item.Finding.Severity == config.SeverityAlert {
			return countNewAlert
		}

		return countNewWarning
	case eventReminded:
		return countStillOpen
	case eventResolved:
		return countResolved
	case eventFailed:
		return countFailed
	default:
		return countRecovered
	}
}

// describe writes one line for a notice.
func describe(item *event) string {
	switch item.Type {
	case eventFailed:
		return "FAILED " + item.Audit + ": " + item.Detail
	case eventRecovered:
		return "RECOVERED " + item.Audit + ": it runs again"
	}

	if item.Finding == nil {
		return strings.ToUpper(item.Type) + " " + item.Audit + " " + item.Problem
	}

	head := map[string]string{
		eventOpened: "NEW", eventEscalated: "NEW", eventReminded: "STILL", eventResolved: "RESOLVED",
	}[item.Type]
	line := head + " " + item.Finding.Severity + " " + item.Audit + " " + item.Finding.Kind

	if about := what(item.Finding); about != "" {
		line += " " + about
	}

	if item.Finding.Detail != "" && item.Type != eventResolved {
		line += ": " + item.Finding.Detail
	}

	if item.Type == eventResolved {
		return line + " (open since " + localTime(item.Opened) + ", last seen " + localTime(item.Finding.At) + ")"
	}

	return line + " (since " + localTime(item.Opened) + ")"
}

// what names what a finding is about: its address, MAC addresses, interface and switch port.
func what(item *finding) string {
	parts := []string{}

	for _, value := range []string{item.IP, item.MAC, item.Previous, item.Interface, item.Where} {
		if value != "" {
			parts = append(parts, value)
		}
	}

	return strings.Join(parts, " ")
}

func plural(count int, word string) string {
	if count == 1 {
		return "1 " + word
	}

	return strconv.Itoa(count) + " " + word + "s"
}

// localTime writes a time as people read it on this host.
func localTime(at time.Time) string {
	//nolint:gosmopolitan // Operators read the times in the zone of this host.
	return at.In(time.Local).Format(time.DateTime)
}
