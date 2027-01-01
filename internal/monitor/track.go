package monitor

import (
	"maps"
	"slices"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/config"
)

// The LAN audits the monitor runs, in the order it runs them: arp-audit right after arp-watch reports what
// the capture stored, and rogue-audit after the others, so the addresses it asks for DNS do not crowd the ARP
// table arp-audit reads. canary-audit follows arp-audit, which records the MAC address and the switch port of
// each host it names. management-audit asks the devices, not the LAN.
const (
	auditARPWatch        = "arp-watch"
	auditARPAudit        = "arp-audit"
	auditCanaryAudit     = "canary-audit"
	auditLoopAudit       = "loop-audit"
	auditPoisonAudit     = "poison-audit"
	auditRogueAudit      = "rogue-audit"
	auditManagementAudit = "management-audit"
	auditUniFi           = "unifi-audit"
)

// cleanRuns is how many runs in a row must not see a problem before it is resolved: what a sample of a few
// seconds finds comes and goes, such as rates around a threshold or an address the ARP cache forgets.
const cleanRuns = 3

// noLongerRuns tells why a problem closed without being seen to end.
const noLongerRuns = "the audit no longer runs"

func audits() []string {
	return []string{
		auditARPWatch, auditARPAudit, auditCanaryAudit, auditLoopAudit, auditPoisonAudit, auditRogueAudit,
		auditManagementAudit, auditUniFi,
	}
}

// auditList names the audits for an error that tells them all.
func auditList() string { return strings.Join(audits(), ", ") }

// auditChoice names the audits as the choice a parameter takes: the last one after "or".
func auditChoice() string {
	names := audits()
	last := len(names) - 1

	return strings.Join(names[:last], ", ") + " or " + names[last]
}

// runs tells whether the monitor runs an audit: those the configuration lists, or without a list the default
// ones; and canary-audit whenever the canary has ports, listed or not, since nothing else tells who connected.
func runs(cfg *config.Config, name string, listed bool) bool {
	switch {
	case name == auditCanaryAudit:
		return len(cfg.Global.Monitor.Canary.Ports) > 0
	case len(cfg.Global.Monitor.Audits) > 0:
		return listed
	default:
		return byDefault(cfg, name)
	}
}

// byDefault tells whether the monitor runs an audit when the configuration lists none. rogue-audit sends a
// DHCP discover and asks every address for DNS on each run, which is only worth it when the configuration sets
// a list of the servers it checks, even an empty one. management-audit connects to every device, which some
// count as failed logins or SNMP requests, so it runs only when listed.
func byDefault(cfg *config.Config, name string) bool {
	lan := &cfg.Global.LAN

	switch name {
	case auditUniFi:
		for _, device := range cfg.Devices {
			if device != nil && !device.Disabled && device.Type == config.KindUniFi {
				return true
			}
		}

		return false
	case auditManagementAudit:
		return false
	case auditRogueAudit:
		return lan.DHCPServers != nil || lan.DNSServers != nil || lan.IPv6Routers != nil ||
			lan.DHCPv6Servers != nil || lan.Gateways != nil || lan.Prefixes != nil
	default:
		return true
	}
}

// tracked tells whether the monitor follows the findings of an audit. arp-watch keeps its findings in the
// LAN state, where arp-audit reports them: following both would notify each one twice.
func tracked(audit string) bool { return audit != auditARPWatch }

// policy is how the monitor notifies, as the configuration says.
type policy struct {
	threshold string
	channels  []string
	remind    time.Duration
}

// notifies tells whether the policy notifies a severity.
func (p *policy) notifies(severity string) bool {
	return config.SeverityRank(severity) > 0 && config.SeverityRank(severity) >= config.SeverityRank(p.threshold)
}

// note adds an event to the history, and to the notices of every channel when it is to be notified.
func (s *state) note(item *event, rules *policy, notify bool) {
	s.Events = append(s.Events, *item)
	s.unrecorded = append(s.unrecorded, *item)

	if !notify {
		return
	}

	for _, name := range rules.channels {
		box := s.channel(name)

		box.Pending = append(box.Pending, *item)
		if extra := len(box.Pending) - mostPending; extra > 0 {
			box.Pending = slices.Delete(box.Pending, 0, extra)
			box.Dropped += extra
		}
	}
}

func (s *state) channel(name string) *channel {
	box := s.Channels[name]
	if box == nil {
		box = &channel{Error: "", Pending: []event{}, Dropped: 0, Failures: 0}
		s.Channels[name] = box
	}

	return box
}

func (s *state) run(audit string) *run {
	last := s.Runs[audit]
	if last == nil {
		last = &run{
			Started: time.Time{}, Error: "", Notes: nil, Unanswered: nil, Seconds: 0, Alerts: 0, Warnings: 0,
			Failures: 0,
		}
		s.Runs[audit] = last
	}

	return last
}

// failed records a run that failed: the first failure in a row is notified.
func (s *state) failed(audit string, started, now time.Time, reason string, rules *policy) {
	last := s.run(audit)
	last.Started, last.Seconds, last.Error = started, now.Sub(started).Seconds(), reason
	last.Notes, last.Unanswered, last.Alerts, last.Warnings = nil, nil, 0, 0
	last.Failures++

	s.resetClean(audit)

	if last.Failures == 1 {
		s.note(&event{
			At: now, Type: eventFailed, Audit: audit, Channel: "", Problem: "", Detail: reason, Finding: nil,
			Opened: time.Time{},
		}, rules, true)
	}
}

// succeeded records a run that worked, follows the problems its report tells and returns the run.
func (s *state) succeeded(audit string, started, now time.Time, found *report, rules *policy) *run {
	last := s.run(audit)
	if last.Failures > 0 {
		s.note(&event{
			At: now, Type: eventRecovered, Audit: audit, Channel: "", Problem: "", Detail: "", Finding: nil,
			Opened: time.Time{},
		}, rules, true)
	}

	seen := problems(found.Findings)
	last.Started, last.Seconds, last.Error, last.Failures = started, now.Sub(started).Seconds(), "", 0
	last.Notes, last.Unanswered = found.Notes, found.Unanswered
	last.Alerts, last.Warnings = 0, 0

	for _, item := range seen {
		switch item.Severity {
		case config.SeverityAlert:
			last.Alerts++
		case config.SeverityWarning:
			last.Warnings++
		}
	}

	if !tracked(audit) {
		return last
	}

	for _, name := range slices.Sorted(maps.Keys(seen)) {
		s.see(audit, seen[name], now, rules)
	}

	// A switch that did not answer hides what it would tell: the run proves no problem over.
	if len(found.Unanswered) == 0 {
		s.clear(audit, seen, found.Unchecked, now, rules)
	} else {
		s.resetClean(audit)
	}

	return last
}

// problems keeps, of each problem the findings tell, the most severe finding and of those the latest. Info
// is no problem.
func problems(found []finding) map[string]finding {
	seen := map[string]finding{}

	for _, item := range found {
		if config.SeverityRank(item.Severity) == 0 || item.Problem == "" {
			continue
		}

		known, ok := seen[item.Problem]
		if !ok || config.SeverityRank(item.Severity) > config.SeverityRank(known.Severity) ||
			(config.SeverityRank(item.Severity) == config.SeverityRank(known.Severity) && item.At.After(known.At)) {
			seen[item.Problem] = item
		}
	}

	return seen
}

// see takes a problem a run saw: a new one, one that became more severe than notified, or one to remind of.
func (s *state) see(audit string, item finding, now time.Time, rules *policy) {
	index := slices.IndexFunc(
		s.Open,
		func(open *issue) bool { return open.Audit == audit && open.Problem == item.Problem },
	)
	if index < 0 {
		open := &issue{
			Opened: now, LastSeen: now, Notified: time.Time{}, Audit: audit, Problem: item.Problem,
			NotifiedSeverity: "", Finding: item, Clean: 0,
		}
		notify := rules.notifies(item.Severity)

		if notify {
			open.notified(item.Severity, now, rules)
		}

		s.Open = append(s.Open, open)
		s.note(open.event(eventOpened, now), rules, notify)

		return
	}

	open := s.Open[index]
	open.LastSeen, open.Finding, open.Clean = now, item, 0

	if !rules.notifies(item.Severity) {
		return
	}

	switch {
	// A severity that goes down and up again, as the spanning tree changing now and a while ago, was told.
	case config.SeverityRank(item.Severity) > config.SeverityRank(open.NotifiedSeverity):
		open.notified(item.Severity, now, rules)
		s.note(open.event(eventEscalated, now), rules, true)
	case len(rules.channels) == 0:
	// One no channel was there for is told to the first one the configuration gets.
	case open.Notified.IsZero(), rules.remind > 0 && now.Sub(open.Notified) >= rules.remind:
		open.Notified = now
		s.note(open.event(eventReminded, now), rules, true)
	}
}

// notified records the severity the history tells of the problem, and when the channels got it, if there are any.
func (i *issue) notified(severity string, now time.Time, rules *policy) {
	i.NotifiedSeverity = severity

	if len(rules.channels) > 0 {
		i.Notified = now
	}
}

// A failed or incomplete audit breaks the sequence of clean runs for its problems.
func (s *state) resetClean(audit string) {
	for _, open := range s.Open {
		if open.Audit == audit {
			open.Clean = 0
		}
	}
}

// clear counts a clean run for the open problems of audit the run did not see, and resolves those it did
// not see for cleanRuns runs. A problem that was notified is notified resolved. One of a kind the run did not check
// starts counting again.
func (s *state) clear(audit string, seen map[string]finding, unchecked []string, now time.Time, rules *policy) {
	s.Open = slices.DeleteFunc(s.Open, func(open *issue) bool {
		if _, still := seen[open.Problem]; open.Audit != audit || still {
			return false
		}

		if slices.Contains(unchecked, open.Finding.Kind) {
			open.Clean = 0

			return false
		}

		open.Clean++
		if open.Clean < cleanRuns {
			return false
		}

		s.note(open.event(eventResolved, now), rules, !open.Notified.IsZero())

		return true
	})
}

// retire closes, without notifying, the problems and forgets the runs of audits that no longer run, and
// forgets the channels no longer configured, with what waited for them.
func (s *state) retire(running []string, rules *policy, now time.Time) {
	s.Open = slices.DeleteFunc(s.Open, func(open *issue) bool {
		if slices.Contains(running, open.Audit) {
			return false
		}

		closed := open.event(eventResolved, now)
		closed.Detail = noLongerRuns
		s.note(closed, rules, false)

		return true
	})

	maps.DeleteFunc(s.Runs, func(audit string, _ *run) bool { return !slices.Contains(running, audit) })
	maps.DeleteFunc(s.Channels, func(name string, _ *channel) bool { return !slices.Contains(rules.channels, name) })
}

func (i *issue) event(kind string, now time.Time) *event {
	latest := i.Finding

	// An audit may give a finding no time, or that of the start of the problem.
	if kind == eventResolved {
		latest.At = i.LastSeen
	}

	return &event{
		At: now, Type: kind, Audit: i.Audit, Channel: "", Problem: i.Problem, Detail: "", Finding: &latest,
		Opened: i.Opened,
	}
}
