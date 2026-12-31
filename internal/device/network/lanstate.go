package network

import (
	"errors"
	"fmt"
	"net/netip"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/filelock"
)

// The state of the LAN audits is one file in the state directory. Its size, the time it keeps addresses and
// events and their count are bounded, so a flood of random addresses cannot grow it without end. Full of all of
// them it takes some 20 MB, which stateLimit has to let in.
const (
	stateFile      = "lan.json"
	stateVersion   = 1
	stateLimit     = 32 << 20
	pairRetention  = 30 * 24 * time.Hour
	eventRetention = 7 * 24 * time.Hour
	mostPairs      = 16384
	mostEvents     = 4096
)

var errState = errors.New("LAN state")

// lanState is what the LAN audits saw: each address with the MAC addresses it had, and the alerts and
// warnings of the last days.
type lanState struct {
	Updated time.Time `json:"updated"`
	// DevicesSince is when arp-audit first read the switches, and Devices the MAC addresses they learned on
	// access ports since then.
	DevicesSince time.Time `json:"devices_since,omitzero"`
	Pairs        []pair    `json:"pairs"`
	// Tables are the pairings the ARP tables of the switches gave, apart from those of this host.
	Tables []tablePair `json:"arp_tables"`
	// Tallies are the addresses each MAC address asked for by ARP within recent, for scans slower than a
	// minute.
	Tallies  []askedBy    `json:"arp_asked"`
	Events   []finding    `json:"events"`
	OwnPorts []ownPort    `json:"own_ports"`
	Devices  []learnedMAC `json:"devices"`
	// KnownSince is when arp-learn first built the inventory of the stations, Known, and LearnUntil until when
	// the audits add the stations they see to it as known. Without an inventory no station is new.
	KnownSince time.Time      `json:"known_since,omitzero"`
	LearnUntil time.Time      `json:"learn_until,omitzero"`
	Known      []knownStation `json:"known"`
	Version    int            `json:"version"`
}

// ownPort is the switch port where loop-audit first found a MAC address of this host: the way toward it.
// Port is empty when that first time found it on several ports.
type ownPort struct {
	Since  time.Time `json:"since"`
	Switch string    `json:"switch"`
	MAC    string    `json:"mac"`
	Port   string    `json:"port"`
}

// pair is an address with a MAC address it had, and where a switch last learned that MAC address.
type pair struct {
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	IP        string    `json:"ip"`
	MAC       string    `json:"mac"`
	Interface string    `json:"interface"`
	Where     string    `json:"where,omitempty"`
}

// observation is an address seen with a MAC address on an interface of this host, and where a switch learned
// that MAC address.
type observation struct {
	ip                netip.Addr
	mac, iface, where string
}

// finding is a finding of kind about the observation, at now.
func (o *observation) finding(now time.Time, severity, kind string) finding {
	return finding{
		At: now, Severity: severity, Kind: kind, IP: o.ip.String(), MAC: o.mac, Previous: "", Interface: o.iface,
		Where: o.where, Detail: "",
	}
}

// updateState reads the state in dir, lets change update it and writes it back, under its lock: the runs of
// monitoring and of MCP clients never lose each other's changes.
func updateState(dir string, change func(*lanState)) error {
	return filelock.Update(dir, stateFile, loadState, change)
}

// emptyState is the state before the first run.
func emptyState() lanState {
	return lanState{
		Updated:      time.Time{},
		DevicesSince: time.Time{},
		Pairs:        []pair{},
		Tables:       []tablePair{},
		Tallies:      []askedBy{},
		Events:       []finding{},
		OwnPorts:     []ownPort{},
		Devices:      []learnedMAC{},
		KnownSince:   time.Time{},
		LearnUntil:   time.Time{},
		Known:        []knownStation{},
		Version:      stateVersion,
	}
}

// loadState reads the state in dir: empty when there is none yet, and an error, never a fresh baseline, when
// the file is not one this version writes.
func loadState(dir string) (lanState, error) {
	state := emptyState()

	var read lanState

	found, err := filelock.ReadJSON(filepath.Join(dir, stateFile), stateLimit, &read, true)
	if filelock.Foreign(found, err, read.Version, stateVersion) {
		return state, fmt.Errorf("%w: %s in %s is not a state this netbrida writes; move it away to start a new "+
			"baseline", errState, stateFile, dir)
	}

	if err != nil || !found {
		return state, err
	}

	read.Pairs = orEmpty(read.Pairs)
	read.Tables = orEmpty(read.Tables)
	read.Tallies = orEmpty(read.Tallies)
	read.Events = orEmpty(read.Events)
	read.OwnPorts = orEmpty(read.OwnPorts)
	read.Devices = orEmpty(read.Devices)
	read.Known = orEmpty(read.Known)

	return read, nil
}

// orEmpty is items, or an empty slice for a list the file left out.
func orEmpty[T any](items []T) []T {
	if items == nil {
		return []T{}
	}

	return items
}

// merge records batch, what one run saw, and returns what changed: an address of this host held by a foreign
// MAC address, an address that took another MAC address or went back to one it had, a MAC address that took
// another address, or a new address, which the first run only records. Pairings the configuration expects,
// and changes of the hosts it exempts, are no finding. The findings about a MAC address tell the switch port
// it was last seen on when the batch does not. Alerts and warnings stay as events.
func (s *lanState) merge(batch []observation, scope *lanScope, now time.Time) []finding {
	// A returning pair must not refresh an expired entry or inherit its old port.
	s.expireAddresses(now)

	baseline := s.Updated.IsZero()
	found := []finding{}
	held := map[string][]netip.Addr{}

	for _, seen := range batch {
		held[seen.mac] = append(held[seen.mac], seen.ip)
	}

	for _, seen := range batch {
		// Before observe records the pairing, which then is no longer new.
		if !baseline {
			if moved, readdressed := s.readdressed(seen, held[seen.mac], scope, now); readdressed {
				found = append(found, moved)
			}
		}

		item, noted := s.observe(seen, scope, now, baseline)
		if noted && !scope.expects(seen.ip, seen.mac) &&
			(!changeKind(item.Kind) || !scope.exempts(seen.ip, seen.mac, item.Previous)) {
			found = append(found, item)
		}
	}

	locate(found, s.placeOf)

	s.Updated = now

	s.recordEvents(found)
	s.prune(now)

	return found
}

// Informational findings belong only to the current report.
func (s *lanState) recordEvents(found []finding) {
	for _, item := range found {
		if item.Severity != severityInfo {
			s.Events = append(s.Events, item)
		}
	}
}

// observe records one observation and returns the finding it makes, if any.
func (s *lanState) observe(seen observation, scope *lanScope, now time.Time, baseline bool) (finding, bool) {
	item := seen.finding(now, severityInfo, kindNew)

	if scope.owns(seen.ip, seen.iface) {
		item.Severity, item.Kind = severityAlert, kindGateway
		item.Detail = "an address of this host answered by another MAC address"

		return item, !scope.ownMACs[seen.mac]
	}

	current, same := s.lookup(&seen)

	switch {
	case same >= 0 && same == current:
		return s.refresh(same, seen, now, item)
	case same >= 0:
		// Back to a MAC address the address had: an alert while the other one held it recently.
		item.Kind, item.Previous, item.Detail = kindFlipFlop, s.Pairs[current].MAC, wasOn(&s.Pairs[current])
		if now.Sub(s.Pairs[current].LastSeen) <= scope.recent {
			item.Severity = severityAlert
		}

		s.touch(same, seen, now)
	case current >= 0:
		item.Kind, item.Previous, item.Detail = kindReassigned, s.Pairs[current].MAC, wasOn(&s.Pairs[current])
		if now.Sub(s.Pairs[current].LastSeen) <= scope.recent {
			item.Severity, item.Kind = severityAlert, kindChanged
		}

		s.add(seen, now)
	default:
		s.add(seen, now)

		if _, assigned := prefixOf(seen.mac); !assigned {
			item.Detail = "random or locally administered MAC address"
		}

		return item, !baseline
	}

	return item, true
}

// wasOn tells the switch port where the MAC address of an earlier pairing was last seen, if any.
func wasOn(earlier *pair) string {
	if earlier.Where == "" {
		return ""
	}

	return earlier.MAC + " was on " + earlier.Where
}

// readdressed finds a MAC address on an IPv4 address it never had while it had another within recent and does
// not hold that one in this run, held being the addresses it holds in it: a host whose address changed, as one
// set by hand does. A pairing the configuration expects, or a host it exempts, is none; nor are the link-local
// addresses a host takes while DHCP does not answer, nor the addresses of this host.
func (s *lanState) readdressed(seen observation, held []netip.Addr, scope *lanScope, now time.Time) (finding, bool) {
	item := seen.finding(now, severityWarning, kindReaddressed)

	if !seen.ip.Is4() || seen.ip.IsLinkLocalUnicast() || scope.own[seen.ip] || scope.ownMACs[seen.mac] {
		return item, false
	}

	if _, same := s.lookup(&seen); same >= 0 {
		return item, false
	}

	last, before := s.lastAddress(seen.mac, item.IP)
	if last < 0 || now.Sub(s.Pairs[last].LastSeen) > scope.recent {
		return item, false
	}

	if slices.Contains(held, before) || scope.expects(seen.ip, seen.mac) || scope.expects(before, seen.mac) ||
		scope.exempts(seen.ip, seen.mac) || scope.exempts(before) {
		return item, false
	}

	earlier := &s.Pairs[last]
	item.Previous, item.Detail = earlier.IP, "had "+earlier.IP+" until "+uniform.LocalTime(earlier.LastSeen)

	if earlier.Where != "" && earlier.Where != seen.where {
		item.Detail += ", on " + earlier.Where
	}

	return item, true
}

// lastAddress finds the pairing of mac with an IPv4 address other than addr seen last, but link-local ones,
// with its address; -1 when there is none.
func (s *lanState) lastAddress(mac, addr string) (int, netip.Addr) {
	last, before := -1, netip.Addr{}

	for index := range s.Pairs {
		entry := &s.Pairs[index]
		if entry.MAC != mac || entry.IP == addr {
			continue
		}

		held, err := netip.ParseAddr(entry.IP)
		if err == nil && held.Is4() && !held.IsLinkLocalUnicast() &&
			(last < 0 || entry.LastSeen.After(s.Pairs[last].LastSeen)) {
			last, before = index, held
		}
	}

	return last, before
}

// placeOf is the switch port where earlier runs last saw mac: on an address, else among the devices the
// forwarding tables learned on access ports; empty when none did.
func (s *lanState) placeOf(mac string) string {
	place, last := "", time.Time{}

	for index := range s.Pairs {
		entry := &s.Pairs[index]
		if entry.MAC == mac && entry.Where != "" && entry.LastSeen.After(last) {
			place, last = entry.Where, entry.LastSeen
		}
	}

	if place != "" {
		return place
	}

	for _, device := range s.Devices {
		if device.MAC == mac {
			return device.Where
		}
	}

	return ""
}

// refresh records that a known pairing was seen again, which is a finding only when its MAC address hangs
// from another switch port than before.
func (s *lanState) refresh(index int, seen observation, now time.Time, item finding) (finding, bool) {
	before := s.Pairs[index].Where
	s.touch(index, seen, now)

	item.Kind, item.Detail = kindMoved, "was on "+before

	return item, before != "" && seen.where != "" && before != seen.where
}

// lookup finds the pairing seen last of the address of seen, and that of the address with its MAC address; -1 when
// there is none.
func (s *lanState) lookup(seen *observation) (int, int) {
	current, same := -1, -1
	text, link := seen.ip.String(), onLink(seen.ip, seen.iface).Zone()

	for index := range s.Pairs {
		entry := &s.Pairs[index]
		if entry.IP != text || link != "" && link != entry.Interface {
			continue
		}

		if current < 0 || entry.LastSeen.After(s.Pairs[current].LastSeen) {
			current = index
		}

		if entry.MAC == seen.mac {
			same = index
		}
	}

	return current, same
}

func (s *lanState) touch(index int, seen observation, now time.Time) {
	entry := &s.Pairs[index]
	entry.LastSeen, entry.Interface = now, seen.iface

	if seen.where != "" {
		entry.Where = seen.where
	}
}

func (s *lanState) add(seen observation, now time.Time) {
	s.Pairs = append(s.Pairs, pair{
		FirstSeen: now, LastSeen: now, IP: seen.ip.String(), MAC: seen.mac, Interface: seen.iface, Where: seen.where,
	})
}

// expireAddresses also runs before arp-learn builds an inventory from the last month of observations.
func (s *lanState) expireAddresses(now time.Time) {
	s.Pairs = slices.DeleteFunc(s.Pairs, func(item pair) bool { return now.Sub(item.LastSeen) > pairRetention })
	s.Devices = slices.DeleteFunc(s.Devices, func(item learnedMAC) bool {
		return now.Sub(item.LastSeen) > pairRetention
	})
}

func (s *lanState) trimDevices() {
	s.Devices = newest(s.Devices, mostDevices, func(item learnedMAC) time.Time { return item.LastSeen })
	slices.SortFunc(s.Devices, func(left, right learnedMAC) int { return strings.Compare(left.MAC, right.MAC) })
}

// newest keeps the most items seen last, latest first.
func newest[T any](items []T, most int, seen func(item T) time.Time) []T {
	slices.SortStableFunc(items, func(left, right T) int { return seen(right).Compare(seen(left)) })

	return items[:min(len(items), most)]
}

// prune drops what is older than its retention, then the oldest beyond the caps, and sorts the pairs by
// address and the events by time.
func (s *lanState) prune(now time.Time) {
	s.expireAddresses(now)
	s.trimDevices()
	s.Events = slices.DeleteFunc(s.Events, func(item finding) bool { return now.Sub(item.At) > eventRetention })
	s.Tallies = slices.DeleteFunc(s.Tallies, func(item askedBy) bool { return now.Sub(item.Last) > eventRetention })

	s.Pairs = newest(s.Pairs, mostPairs, func(item pair) time.Time { return item.LastSeen })
	s.Events = newest(s.Events, mostEvents, func(item finding) time.Time { return item.At })
	slices.Reverse(s.Events)

	slices.SortStableFunc(s.Pairs, func(left, right pair) int {
		if order := addrOrder(left.IP, right.IP); order != 0 {
			return order
		}

		return strings.Compare(left.MAC, right.MAC)
	})

	s.pruneTables(now)
}

// recentEvents are the events still recent on the interfaces this run audits and in the ARP tables of the
// switches it asked, but those of rogue servers, which rogue-audit reports.
func (s *lanState) recentEvents(now time.Time, scope *lanScope, asked map[string]bool) []finding {
	found := []finding{}

	for _, item := range s.Events {
		if (scope.interfaces[item.Interface] || fromTable(&item, asked)) && now.Sub(item.At) <= scope.recent &&
			!rogueKind(item.Kind) {
			found = append(found, item)
		}
	}

	return found
}

// recentRogue are the events of rogue servers arp-watch heard on the interfaces this run audits, still recent.
func (s *lanState) recentRogue(now time.Time, scope *lanScope) []finding {
	found := []finding{}

	for _, item := range s.Events {
		if scope.interfaces[item.Interface] && now.Sub(item.At) <= scope.recent && rogueKind(item.Kind) {
			found = append(found, item)
		}
	}

	return found
}

// since is when the pairing of seen was first seen.
func (s *lanState) since(seen *observation) time.Time {
	_, same := s.lookup(seen)
	if same < 0 {
		return time.Time{}
	}

	return s.Pairs[same].FirstSeen
}
