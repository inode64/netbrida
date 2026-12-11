package network

import (
	"cmp"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"
)

const (
	// arpTablePrefix starts where a finding of the ARP table of a switch comes from; the switch name follows.
	arpTablePrefix = "ARP table of "
	// thisHost names the host netbrida runs on where the name of a switch would go.
	thisHost = "this host"
)

// tablePair is an address with a MAC address the ARP table of a switch gave it.
type tablePair struct {
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	IP        string    `json:"ip"`
	MAC       string    `json:"mac"`
	Switch    string    `json:"switch"`
}

// tableWhere is where a finding of the ARP table of the switch name comes from.
func tableWhere(name string) string { return arpTablePrefix + name }

// inTables tells a MAC address with the hosts whose ARP tables give it to an address.
func inTables(mac, tables string) string { return mac + " (" + arpTablePrefix + tables + ")" }

// mergeTables records the ARP tables of the switches and returns what changed since earlier runs, as merge
// does with the table of this host, for each switch apart: an address the table gives another MAC address
// than before (changed, or reassigned when the earlier one was gone for longer than recent) or one it had
// (flip-flop). A switch that routes sees ARP spoofing aimed at it or at the hosts it routes for, whose frames
// never reach this host. A first sighting is no finding, and neither are this host's addresses, which
// switchView.findings checks, nor pairings the configuration expects.
func (s *lanState) mergeTables(view *switchView, scope *lanScope, now time.Time) []finding {
	index := map[string][]int{}

	for position, entry := range s.Tables {
		key := entry.Switch + "|" + entry.IP
		index[key] = append(index[key], position)
	}

	found := []finding{}

	for _, addr := range slices.SortedFunc(maps.Keys(view.arp), netip.Addr.Compare) {
		for _, sight := range view.arp[addr] {
			key := sight.device + "|" + addr.String()

			item, noted := s.observeTable(index, key, addr, &sight, scope.recent, now)
			if noted && !scope.own[addr] && !scope.expects(addr, sight.mac) &&
				!scope.exempts(addr, sight.mac, item.Previous) {
				item.Detail = portsOf(item.MAC, item.Previous, func(mac string) string {
					return cmp.Or(view.where[mac].place, s.placeOf(mac))
				})
				found = append(found, item)
			}
		}
	}

	for _, item := range found {
		if item.Severity != severityInfo {
			s.Events = append(s.Events, item)
		}
	}

	s.prune(now)

	return found
}

// portsOf tells the switch ports where place finds a MAC address and the one it replaced, which an ARP table
// does not tell.
func portsOf(mac, previous string, place func(mac string) string) string {
	parts := []string{}

	if where := place(mac); where != "" {
		parts = append(parts, mac+" is on "+where)
	}

	if previous == "" {
		return strings.Join(parts, ", ")
	}

	if where := place(previous); where != "" {
		parts = append(parts, previous+" was on "+where)
	}

	return strings.Join(parts, ", ")
}

// observeTable records that the ARP table of a switch gives addr the MAC address of sight, with index the
// positions of the earlier pairings of each switch and address, and returns the finding it makes, if any.
func (s *lanState) observeTable(index map[string][]int, key string, addr netip.Addr, sight *arpSighting,
	recent time.Duration, now time.Time,
) (finding, bool) {
	current, same := -1, -1

	for _, position := range index[key] {
		entry := &s.Tables[position]
		if current < 0 || entry.LastSeen.After(s.Tables[current].LastSeen) {
			current = position
		}

		if entry.MAC == sight.mac {
			same = position
		}
	}

	item := finding{
		At: now, Severity: severityInfo, Kind: kindReassigned, IP: addr.String(), MAC: sight.mac, Previous: "",
		Interface: "", Where: tableWhere(sight.device), Detail: "",
	}

	if same >= 0 {
		previous := s.Tables[current]
		s.Tables[same].LastSeen = now

		if same == current {
			return item, false
		}

		item.Kind, item.Previous = kindFlipFlop, previous.MAC
		if now.Sub(previous.LastSeen) <= recent {
			item.Severity = severityAlert
		}

		return item, true
	}

	index[key] = append(index[key], len(s.Tables))
	s.Tables = append(s.Tables, tablePair{
		FirstSeen: now, LastSeen: now, IP: addr.String(), MAC: sight.mac, Switch: sight.device,
	})

	if current < 0 {
		return item, false
	}

	item.Previous = s.Tables[current].MAC
	if now.Sub(s.Tables[current].LastSeen) <= recent {
		item.Severity, item.Kind = severityAlert, kindChanged
	}

	return item, true
}

// pruneTables drops the pairings of the switches older than their retention, then the oldest beyond the cap,
// and sorts the rest by switch and address.
func (s *lanState) pruneTables(now time.Time) {
	s.Tables = slices.DeleteFunc(s.Tables, func(item tablePair) bool { return now.Sub(item.LastSeen) > pairRetention })

	slices.SortStableFunc(s.Tables, func(left, right tablePair) int { return right.LastSeen.Compare(left.LastSeen) })
	s.Tables = s.Tables[:min(len(s.Tables), mostPairs)]

	slices.SortStableFunc(s.Tables, func(left, right tablePair) int {
		if order := strings.Compare(left.Switch, right.Switch); order != 0 {
			return order
		}

		if order := addrOrder(left.IP, right.IP); order != 0 {
			return order
		}

		return strings.Compare(left.MAC, right.MAC)
	})
}

// fromTable reports whether an event comes from the ARP table of one of the switches this run asked.
func fromTable(item *finding, asked map[string]bool) bool {
	name, isTable := strings.CutPrefix(item.Where, arpTablePrefix)

	return item.Interface == "" && isTable && asked[name]
}
