package network

import (
	"cmp"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/config"
)

// Kinds of findings of the forwarding tables of the switches.
const (
	// kindNewDevice is a MAC address a switch learned on an access port for the first time.
	kindNewDevice = "new-device"
	// kindCrowdedPort is an access port that holds more MAC addresses than lan.max_port_macs.
	kindCrowdedPort = "crowded-port"
	// kindMACFlood is an access port that holds as many MAC addresses as a flood leaves.
	kindMACFlood = "mac-flood"
)

const (
	defaultPortMACs = 4
	// floodMACs is far more hosts than hang from one port through an access point or a small switch, and far
	// fewer than a MAC flood, thousands a second, leaves in a forwarding table.
	floodMACs = 256
	// listedMACs is how many MAC addresses the detail of a port names.
	listedMACs  = 8
	mostDevices = 16384
)

// learnedMAC is a MAC address a switch learned on an access port, and the port it was last learned on.
type learnedMAC struct {
	FirstSeen time.Time `json:"first_seen"`
	LastSeen  time.Time `json:"last_seen"`
	MAC       string    `json:"mac"`
	Where     string    `json:"where"`
}

// portAudit is what arp-audit audits the access ports with.
type portAudit struct {
	now   time.Time
	lan   *config.LAN
	view  *switchView
	notes *noter
	scope *lanScope
	// batch is what the ARP table of this host holds, which tells the address of a new device.
	batch []observation
}

// accessFindings records in state the MAC addresses the switches learned on access ports, and reports the
// ports that hold too many and the devices first learned within recent.
func (f *functions) accessFindings(state *lanState, run *portAudit) []finding {
	ports := run.view.accessPorts(run.lan.Uplinks)
	unlearned := state.DevicesSince.IsZero()
	devices := state.learn(ports, run.lan, run.now, run.scope.recent, len(run.view.unanswered) == 0)

	// Once arp-learn built the inventory, new-station tells the new devices, those the switches learned too.
	if state.inventoried() {
		devices = nil
	}

	f.describeDevices(devices, run.batch)

	if len(ports) > 0 {
		run.notes.notef("switches: %d MAC addresses on %d access ports", accessMACs(ports), len(ports))
	}

	switch {
	case unlearned && !state.DevicesSince.IsZero():
		run.notes.notef("first run that reads the switches: baseline of %d MAC addresses recorded",
			len(state.Devices))
	case unlearned && len(ports) > 0:
		run.notes.notef("a switch did not answer: no baseline of the MAC addresses is recorded until every switch " +
			"answers")
	}

	return append(portFindings(ports, run.lan, run.view, run.now, run.notes), devices...)
}

// accessPort is a switch port without an LLDP neighbor, with the MAC addresses learned nearest there.
type accessPort struct {
	macs []string
	at   edge
}

// accessPorts groups the MAC addresses the switches learned by the access port each hangs from, but the
// uplinks of the configuration, where the MAC addresses of this host and its guests are learned. A MAC address
// learned on several ports hangs from the one with the fewest, so the ports between switches hold none.
func (v *switchView) accessPorts(uplinks []config.Uplink) map[string]*accessPort {
	ports := map[string]*accessPort{}

	for mac, place := range v.where {
		if listedPort(uplinks, place.device, place.port, place.number) {
			continue
		}

		port := ports[place.place]
		if port == nil {
			port = &accessPort{macs: nil, at: place}
			ports[place.place] = port
		}

		port.macs = append(port.macs, mac)
	}

	for _, port := range ports {
		slices.Sort(port.macs)
	}

	return ports
}

// accessMACs counts the MAC addresses of ports.
func accessMACs(ports map[string]*accessPort) int {
	count := 0
	for _, port := range ports {
		count += len(port.macs)
	}

	return count
}

// listedPort tells whether list names the port of a switch, by its name or number.
func listedPort(list []config.Uplink, device, name string, number int) bool {
	return slices.ContainsFunc(list, func(entry config.Uplink) bool {
		return entry.Switch == device && (entry.Port == name || entry.Port == strconv.Itoa(number))
	})
}

// A port listed as an uplink since the last run is no longer evidence of a station's location.
// Keep the stations and their dates so learning an access port does not make them new or moved.
func (s *lanState) forgetUplinks(links []config.Uplink, names map[string]map[int]string) {
	if len(links) == 0 {
		return
	}

	places := make(map[string]bool, len(links))
	for _, link := range links {
		prefix := link.Switch + " "
		places[prefix+link.Port] = true

		number, err := strconv.Atoi(link.Port)
		if err != nil || strconv.Itoa(number) != link.Port {
			continue
		}

		places[prefix+"port "+link.Port] = true
		if name := names[link.Switch][number]; name != "" {
			places[prefix+name] = true
		}
	}

	clearPlace := func(place *string) {
		if places[*place] {
			*place = ""
		}
	}

	for index := range s.Pairs {
		clearPlace(&s.Pairs[index].Where)
	}

	for index := range s.Devices {
		clearPlace(&s.Devices[index].Where)
	}

	for index := range s.Known {
		clearPlace(&s.Known[index].Where)
	}
}

// portLimit is how many MAC addresses an access port takes: more make it a crowded one.
func portLimit(lan *config.LAN) int { return cmp.Or(lan.MaxPortMACs, defaultPortMACs) }

// floodLimit is how many MAC addresses make a flood on a port: never as few as a crowded port holds.
func floodLimit(lan *config.LAN) int { return max(floodMACs, portLimit(lan)+1) }

// portFindings reports the access ports that hold more MAC addresses than lan.max_port_macs, but the shared
// ports, and as an alert those that hold as many as a flood leaves. A switch that did not answer leaves the
// MAC addresses behind it on the port toward it, so then no port is counted.
func portFindings(ports map[string]*accessPort, lan *config.LAN, view *switchView, now time.Time,
	notes *noter,
) []finding {
	if len(view.unanswered) > 0 {
		notes.notef("a switch did not answer: the MAC addresses of each access port are not counted, since those " +
			"behind it hang from the port toward it")

		return nil
	}

	most := portLimit(lan)
	found := []finding{}

	for _, port := range ports {
		item := finding{
			At: now, Severity: severityWarning, Kind: kindCrowdedPort, IP: "", MAC: "", Previous: "", Interface: "",
			Where: port.at.place, Detail: describePort(port.macs),
		}

		switch {
		case len(port.macs) >= floodLimit(lan):
			item.Severity, item.Kind = severityAlert, kindMACFlood
		case len(port.macs) <= most || listedPort(lan.SharedPorts, port.at.device, port.at.port, port.at.number):
			continue
		}

		found = append(found, item)
	}

	return found
}

// describePort tells how many MAC addresses a port holds, how many of them are random or locally
// administered, as those of a flood are, and the first ones.
func describePort(macs []string) string {
	local := 0

	for _, mac := range macs {
		if _, assigned := prefixOf(mac); !assigned {
			local++
		}
	}

	text := fmt.Sprintf("holds %d MAC addresses", len(macs))
	if local > 0 {
		text += fmt.Sprintf(", %d random or locally administered", local)
	}

	shown := macs[:min(len(macs), listedMACs)]
	text += ": " + strings.Join(shown, ", ")

	if len(macs) > len(shown) {
		text += fmt.Sprintf(" and %d more", len(macs)-len(shown))
	}

	return text
}

// learn records the MAC addresses learned on the access ports, but on shared and flooded ports, and returns
// those first learned within recent. The first run that reads the switches, every one of them, records a
// baseline: one without a switch would leave out the devices behind it, all new once it answers.
func (s *lanState) learn(ports map[string]*accessPort, lan *config.LAN, now time.Time, recent time.Duration,
	answered bool,
) []finding {
	if len(ports) > 0 && answered && s.DevicesSince.IsZero() {
		s.DevicesSince = now
	}

	s.record(ports, lan, now)
	defer s.trimDevices()

	found := []finding{}
	if s.DevicesSince.IsZero() {
		return found
	}

	for _, item := range s.Devices {
		if item.FirstSeen.After(s.DevicesSince) && now.Sub(item.FirstSeen) <= recent {
			found = append(found, finding{
				At: item.FirstSeen, Severity: severityWarning, Kind: kindNewDevice, IP: "", MAC: item.MAC, Previous: "",
				Interface: "", Where: item.Where, Detail: "",
			})
		}
	}

	return found
}

// record keeps each MAC address of ports, and the port it was learned on.
func (s *lanState) record(ports map[string]*accessPort, lan *config.LAN, now time.Time) {
	known := make(map[string]int, len(s.Devices))
	for index, item := range s.Devices {
		known[item.MAC] = index
	}

	for _, port := range ports {
		if listedPort(lan.SharedPorts, port.at.device, port.at.port, port.at.number) ||
			len(port.macs) >= floodLimit(lan) {
			continue
		}

		for _, mac := range port.macs {
			index, seen := known[mac]
			if !seen {
				known[mac] = len(s.Devices)
				s.Devices = append(s.Devices, learnedMAC{FirstSeen: now, LastSeen: now, MAC: mac, Where: port.at.place})

				continue
			}

			s.Devices[index].LastSeen, s.Devices[index].Where = now, port.at.place
		}
	}
}

// describeNew tells, after why each new device or station is new, its maker.
func (f *functions) describeNew(found []finding, why string) {
	if len(found) == 0 {
		return
	}

	macs := make([]string, 0, len(found))
	for _, item := range found {
		macs = append(macs, item.MAC)
	}

	names := f.makers(macs)

	for index := range found {
		item := &found[index]

		prefix, assigned := prefixOf(item.MAC)
		item.Detail = why + "; maker " + cmp.Or(names[prefix], "unknown")

		if !assigned {
			item.Detail = why + "; random or locally administered MAC address"
		}
	}
}

// describeDevices tells the maker of each new device, and the address and interface this host has for it.
func (f *functions) describeDevices(found []finding, batch []observation) {
	f.describeNew(found, "first learned on an access port")

	for index := range found {
		item := &found[index]

		if at := slices.IndexFunc(batch, func(seen observation) bool { return seen.mac == item.MAC }); at >= 0 {
			item.IP, item.Interface = batch[at].ip.String(), batch[at].iface
		}
	}
}
