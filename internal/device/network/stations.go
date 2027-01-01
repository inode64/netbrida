package network

import (
	"cmp"
	"context"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/uniform"
)

// kindNewStation is a MAC address the inventory of arp-learn did not hold, as arpwatch tells a new station.
const kindNewStation = "new-station"

const (
	paramMACs   = "macs"
	paramForget = "forget"
	paramList   = "list"
	// defaultLearn is how long the audits learn after arp-learn by default: a day sees the devices that are on
	// for only part of it.
	defaultLearn = 24 * time.Hour
	mostLearn    = 30 * 24 * time.Hour
	// knownRetention is how long the inventory keeps a station unseen; one that comes back later is new
	// again, as arpwatch tells new activity. mostKnown bounds it against a flood of made-up MAC addresses.
	knownRetention = 365 * 24 * time.Hour
	mostKnown      = 16384
)

// knownStation is a MAC address of the inventory, with the address, interface and switch port it was last
// seen with. Learned marks those arp-learn recorded, or the audits while it had them learn; the others were
// new when first seen.
type knownStation struct {
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	MAC       string    `json:"mac"`
	IP        string    `json:"ip,omitempty"`
	Interface string    `json:"interface,omitempty"`
	Where     string    `json:"where,omitempty"`
	Learned   bool      `json:"learned"`
}

// stationSighting is a MAC address a run saw, at a time when it comes from what earlier runs kept, with the
// address, interface and switch port it knows for it.
type stationSighting struct {
	at                    time.Time
	mac, ip, iface, where string
}

// inventoried tells whether arp-learn has built the inventory: without one no station is new.
func (s *lanState) inventoried() bool { return !s.KnownSince.IsZero() }

// see records in the inventory the stations a run saw, known when learned is set or while arp-learn has the
// audits learn, and returns how many it added. Without an inventory it records nothing.
func (s *lanState) see(seen []stationSighting, now time.Time, learned bool) int {
	if !s.inventoried() {
		return 0
	}

	// A station returning after the retention is new, even if no audit ran in the meantime.
	s.expireKnown(now)

	index := make(map[string]int, len(s.Known))
	for at, item := range s.Known {
		index[item.MAC] = at
	}

	added := 0

	for _, item := range seen {
		when := cmp.Or(item.at, now)

		position, known := index[item.mac]
		if !known {
			index[item.mac] = len(s.Known)
			s.Known = append(s.Known, knownStation{
				FirstSeen: when, LastSeen: when, MAC: item.mac, IP: item.ip, Interface: item.iface, Where: item.where,
				Learned: learned || now.Before(s.LearnUntil),
			})
			added++

			continue
		}

		entry := &s.Known[position]
		entry.Learned = entry.Learned || learned

		// At the same time an audit knows more than arp-learn with macs, which tells no address nor port.
		if !when.Before(entry.LastSeen) {
			entry.LastSeen = when
			entry.IP, entry.Interface = stationAddress(item.ip, entry.IP), cmp.Or(item.iface, entry.Interface)
			entry.Where = cmp.Or(item.where, entry.Where)
		}
	}

	return added
}

// stationAddress is the address the inventory keeps for a station seen at seen that had kept: an IPv4 address
// over the IPv6 ones a capture also hears, as a host holds several of them and global.lan.known lists IPv4
// networks the most.
func stationAddress(seen, kept string) string {
	addr, err := netip.ParseAddr(seen)
	if err != nil {
		return kept
	}

	before, err := netip.ParseAddr(kept)
	if err == nil && before.Is4() && !addr.Is4() {
		return kept
	}

	return seen
}

// newStations are the stations of the inventory that were not learned, first seen within recent on the
// interfaces this run audits, but those the configuration knows.
func (s *lanState) newStations(now time.Time, scope *lanScope) []finding {
	found := []finding{}

	for _, item := range s.Known {
		if item.Learned || now.Sub(item.FirstSeen) > scope.recent || scope.known(item.IP, item.MAC) ||
			item.Interface != "" && !scope.interfaces[item.Interface] {
			continue
		}

		found = append(found, finding{
			At: item.FirstSeen, Severity: severityWarning, Kind: kindNewStation, IP: item.IP, MAC: item.MAC,
			Previous: "", Interface: item.Interface, Where: item.Where, Detail: "",
		})
	}

	return found
}

func (s *lanState) expireKnown(now time.Time) {
	s.Known = slices.DeleteFunc(s.Known, func(item knownStation) bool {
		return now.Sub(item.LastSeen) > knownRetention
	})
}

// trimKnown applies the cap after the run has refreshed the stations it saw.
func (s *lanState) trimKnown() {
	s.Known = newest(s.Known, mostKnown, func(item knownStation) time.Time { return item.LastSeen })
	slices.SortFunc(s.Known, func(left, right knownStation) int { return strings.Compare(left.MAC, right.MAC) })
}

// sightings are the stations of a batch, with the switch port earlier runs saw each on when the batch does not
// tell it, and then the MAC addresses the switches learned on access ports, but on flooded ones, with the
// address earlier runs saw each hold.
func (s *lanState) sightings(batch []observation, ports map[string]*accessPort, lan *config.LAN) []stationSighting {
	seen := make([]stationSighting, 0, len(batch))
	listed := map[string]bool{}

	for _, item := range batch {
		listed[item.mac] = true
		seen = append(seen, stationSighting{
			at: time.Time{}, mac: item.mac, ip: item.ip.String(), iface: item.iface,
			where: cmp.Or(item.where, s.placeOf(item.mac)),
		})
	}

	for _, port := range ports {
		if len(port.macs) >= floodLimit(lan) {
			continue
		}

		for _, mac := range port.macs {
			if listed[mac] {
				continue
			}

			listed[mac] = true
			item := stationSighting{at: time.Time{}, mac: mac, ip: "", iface: "", where: port.at.place}

			if _, addr := s.lastAddress(mac, ""); addr.IsValid() {
				item.ip = addr.String()
			}

			seen = append(seen, item)
		}
	}

	return seen
}

// history are the stations the audits saw in the last days: the addresses and MAC addresses of this host's
// ARP table and captures, and the MAC addresses the switches learned on access ports.
func (s *lanState) history() []stationSighting {
	seen := make([]stationSighting, 0, len(s.Pairs)+len(s.Devices))

	for _, item := range s.Pairs {
		seen = append(seen, stationSighting{
			at: item.LastSeen, mac: item.MAC, ip: item.IP, iface: item.Interface, where: item.Where,
		})
	}

	for _, item := range s.Devices {
		seen = append(seen, stationSighting{at: item.LastSeen, mac: item.MAC, ip: "", iface: "", where: item.Where})
	}

	return seen
}

// knownByConfig tells the stations the configuration knows, which are never new: those of global.lan.known by
// MAC address or address, the hosts of global.lan.hosts and the MAC addresses of global.lan.expected, and this
// host.
func knownByConfig(lan *config.LAN, scope *lanScope) (func(ip, mac string) bool, error) {
	known, err := lan.KnownHosts()
	if err != nil {
		return nil, fmt.Errorf("lan known: %w", err)
	}

	macs := map[string]bool{}
	for mac := range scope.ownMACs {
		macs[mac] = true
	}

	for index := range lan.Hosts {
		macs[lan.Hosts[index].HardwareAddr()] = true
	}

	for _, entry := range scope.expected {
		for _, mac := range entry.macs {
			macs[mac] = true
		}
	}

	return func(ip, mac string) bool {
		if macs[mac] || slices.Contains(known.MACs, mac) {
			return true
		}

		addr, err := netip.ParseAddr(ip)

		return err == nil && known.Allows(addr, "")
	}, nil
}

// stationFindings records in the inventory the stations of a run, with the MAC addresses the switches learned
// on access ports when it read them, and reports the new ones first seen within recent.
func (f *functions) stationFindings(state *lanState, run *portAudit) []finding {
	if !state.inventoried() {
		return nil
	}

	var ports map[string]*accessPort
	if run.view != nil {
		ports = run.view.accessPorts(run.lan.Uplinks)
	}

	added := state.see(state.sightings(run.batch, ports, run.lan), run.now, false)
	if run.now.Before(state.LearnUntil) {
		run.notes.notef("learning stations until %s: %d added to the inventory", uniform.LocalTime(state.LearnUntil),
			added)
	}

	// Report all the new stations, even if they do not all fit in the saved inventory.
	found := state.newStations(run.now, run.scope)
	state.trimKnown()
	f.describeNew(found, "not in the inventory of arp-learn")

	return found
}

func (f *functions) arpLearnSpec() *action.Spec {
	learn := spec("arp-learn", "Build the inventory of the stations of the LAN that arp-audit and arp-watch "+
		"check, as arpwatch learns its stations: once it exists, a MAC address they see that it does not hold "+
		"is a warning, new-station, with its address, maker and the switch port it hangs from, and they add it. "+
		"It learns, as known, the stations of the ARP table of this host, the MAC addresses the switches you "+
		"may read learned on access ports, and those the audits kept in their state from the last 30 days; "+
		"then the audits keep learning what they see for duration, so that the devices that are on only part "+
		"of the day are not new the first time. With macs it learns only those MAC addresses, such as a new "+
		"station you accept, without opening a learning time. global.lan.known, the hosts of global.lan.hosts "+
		"and the MAC addresses of global.lan.expected are never new. list shows the inventory, and forget "+
		"drops it, which turns new-station off. Learning and forgetting need write access, as they decide what "+
		"is reported.",
		f.arpLearn,
		slices.Concat([]action.Param{
			interfaceParam(),
			param(paramDuration, action.String, false, "How long arp-audit and arp-watch keep learning the "+
				"stations they see (default 24h, 0s to 720h)."),
			param(paramMACs, action.Lines, false, "Learn only these MAC addresses, one per line, once the "+
				"inventory exists."),
			param(paramForget, action.Boolean, false, "Drop the inventory: no station is new until arp-learn "+
				"runs again."),
			param(paramList, action.Boolean, false, "Show the inventory, read only."),
		}, switchSelection(), []action.Param{switchesAsked(), jsonParam()})...,
	)
	learn.Change = &action.Change{Level: config.LevelWrite, Asked: func(args action.Args) bool {
		return !args.Bool(paramList)
	}}

	return learn
}

// learnReport is the JSON object of arp-learn: how many stations it learned and added, how many the inventory
// holds and until when the audits learn; with list, the stations.
type learnReport struct {
	LearnUntil time.Time      `json:"learn_until,omitzero"`
	Notes      []string       `json:"notes"`
	Stations   []knownStation `json:"stations,omitempty"`
	Learned    int            `json:"learned"`
	Added      int            `json:"added"`
	Inventory  int            `json:"inventory"`
}

func (f *functions) arpLearn(ctx context.Context, req *action.Request) error {
	asked := 0

	for _, name := range []string{paramMACs, paramForget, paramList} {
		if req.Args.Has(name) {
			asked++
		}
	}

	if asked > 1 || asked == 1 && req.Args.Has(paramDuration) {
		return fmt.Errorf("%w: give one of macs, forget, list and duration", action.ErrArguments)
	}

	notes := &noter{req: req, notes: []string{}}
	report := &learnReport{
		LearnUntil: time.Time{}, Notes: nil, Stations: nil, Learned: 0, Added: 0, Inventory: 0,
	}

	var err error

	switch {
	case req.Args.Bool(paramList):
		err = listKnown(req, report, f.now())
	case req.Args.Bool(paramForget):
		err = forgetKnown(req, report, notes)
	case req.Args.Has(paramMACs):
		err = f.learnMACs(req, report, notes)
	default:
		err = f.learnLAN(ctx, req, report, notes)
	}

	if err != nil {
		return err
	}

	report.Notes = notes.notes

	if req.Args.Bool(paramJSON) {
		return uniform.PrintJSON(req, report)
	}

	if report.Stations != nil {
		return printKnown(req, report.Stations)
	}

	return req.Err()
}

// learnLAN learns the stations this host sees now and those of the last days, and has the audits learn for
// duration.
func (f *functions) learnLAN(ctx context.Context, req *action.Request, report *learnReport, notes *noter) error {
	window, err := duration(req, paramDuration, defaultLearn, 0, mostLearn)
	if err != nil {
		return err
	}

	scope, err := f.scope(req)
	if err != nil {
		return err
	}

	view, err := f.readSwitches(ctx, req, notes, "arp-learn")
	if err != nil {
		return err
	}

	entries, err := neighbours(f.arp)
	if err != nil {
		return err
	}

	batch := observations(entries, scope, view)
	lan := &req.Config.Global.LAN
	now := f.now()

	return updateState(req.State(), func(state *lanState) {
		if !state.inventoried() {
			state.KnownSince = now
		}

		if until := now.Add(window); req.Args.Has(paramDuration) || until.After(state.LearnUntil) {
			state.LearnUntil = until
		}

		state.forgetUplinks(view.uplinks, view.names)
		state.expireAddresses(now)
		current := state.sightings(batch, view.accessPorts(lan.Uplinks), lan)
		past := state.history()
		report.learn(state, slices.Concat(current, past), now)
		report.LearnUntil = state.LearnUntil

		notes.notef("learned %d stations: %d seen now and %d the audits kept from the last 30 days; %d new to the "+
			"inventory, which holds %d", report.Learned, distinctMACs(current), distinctMACs(past),
			report.Added, report.Inventory)

		if window > 0 {
			notes.notef("arp-audit and arp-watch learn the stations they see until %s; then a station the "+
				"inventory does not hold is a new-station warning", uniform.LocalTime(state.LearnUntil))
		} else {
			notes.notef("from now on a station the inventory does not hold is a new-station warning")
		}
	})
}

func (r *learnReport) learn(state *lanState, seen []stationSighting, now time.Time) {
	r.Added = state.see(seen, now, true)
	state.trimKnown()

	r.Learned, r.Inventory = distinctMACs(seen), len(state.Known)
}

func distinctMACs(seen []stationSighting) int {
	macs := map[string]bool{}
	for _, item := range seen {
		macs[item.mac] = true
	}

	return len(macs)
}

// learnMACs learns the MAC addresses asked for, such as new stations the user accepts.
func (f *functions) learnMACs(req *action.Request, report *learnReport, notes *noter) error {
	asked := req.Args.Lines(paramMACs)
	seen := make([]stationSighting, 0, len(asked))

	for _, text := range asked {
		mac, valid := config.EthernetMAC(text)
		if !valid {
			return fmt.Errorf("%w: %q is not a MAC address", action.ErrArguments, text)
		}

		seen = append(seen, stationSighting{at: time.Time{}, mac: mac, ip: "", iface: "", where: ""})
	}

	var missing bool

	err := updateState(req.State(), func(state *lanState) {
		if !state.inventoried() {
			missing = true

			return
		}

		report.learn(state, seen, f.now())
		notes.notef("learned %d MAC addresses, %d new to the inventory, which holds %d", report.Learned,
			report.Added, report.Inventory)
	})

	if err == nil && missing {
		err = fmt.Errorf("%w: there is no inventory yet: run arp-learn without macs first", action.ErrArguments)
	}

	return err
}

// forgetKnown drops the inventory.
func forgetKnown(req *action.Request, report *learnReport, notes *noter) error {
	return updateState(req.State(), func(state *lanState) {
		dropped := len(state.Known)
		state.Known, state.KnownSince, state.LearnUntil = []knownStation{}, time.Time{}, time.Time{}
		report.Inventory = 0

		notes.notef("inventory of %d stations dropped: no station is new until arp-learn runs again", dropped)
	})
}

// listKnown reads the inventory, as the other readers of the state do: whole, since it is replaced whole, and
// without writing it back, which read access does not allow.
func listKnown(req *action.Request, report *learnReport, now time.Time) error {
	state, err := loadState(req.State())
	if err != nil {
		return err
	}

	state.expireKnown(now)
	state.trimKnown()
	report.Stations = state.Known

	hide := req.HideUnread()
	for index := range report.Stations {
		report.Stations[index].Where = hide(report.Stations[index].Where)
	}

	report.Inventory, report.LearnUntil = len(state.Known), state.LearnUntil

	return nil
}

// printKnown writes the inventory: each station with its address, switch port, when it was first and last
// seen, and whether it was learned or new.
func printKnown(req *action.Request, stations []knownStation) error {
	if len(stations) == 0 {
		req.Printf("the inventory is empty: run arp-learn to build it")

		return req.Err()
	}

	rows := make([][]string, 0, 1+len(stations))
	rows = append(rows, []string{headMAC, "IP", headInterface, headWhere, "FIRST SEEN", "LAST SEEN", "LEARNED"})

	for _, item := range stations {
		rows = append(rows, []string{
			item.MAC, cmp.Or(item.IP, noValue), cmp.Or(item.Interface, noValue), cmp.Or(item.Where, noValue),
			uniform.LocalTime(item.FirstSeen), uniform.LocalTime(item.LastSeen), strconv.FormatBool(item.Learned),
		})
	}

	return uniform.PrintTable(req, rows)
}
