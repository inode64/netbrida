package network

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"net/netip"
	"os"
	"path"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/transport/snmpclient"
)

// OIDs loop-audit reads: the spanning tree of BRIDGE-MIB, per port and how often the topology changed, and
// the broadcast and multicast counters of IF-MIB.
const (
	stpPortState         = ".1.3.6.1.2.1.17.2.15.1.3"
	stpPortEnable        = ".1.3.6.1.2.1.17.2.15.1.4"
	stpTopChanges        = ".1.3.6.1.2.1.17.2.4.0"
	stpSinceChange       = ".1.3.6.1.2.1.17.2.3.0"
	ifHCInMulticastPkts  = ".1.3.6.1.2.1.31.1.1.1.8"
	ifHCInBroadcastPkts  = ".1.3.6.1.2.1.31.1.1.1.9"
	ifHCOutMulticastPkts = ".1.3.6.1.2.1.31.1.1.1.12"
	ifHCOutBroadcastPkts = ".1.3.6.1.2.1.31.1.1.1.13"
)

// OIDs that tell the members of a link aggregation: ifStackStatus of IF-MIB, by higher and lower layer, and
// for agents without it, such as a TP-Link SG3428, the column of TP-Link's private port table that names
// the LAG of each port by ifIndex, "LAG1" or "---".
const (
	ifStackStatus  = ".1.3.6.1.2.1.31.1.2.1.3"
	tplinkPortLAG  = ".1.3.6.1.4.1.11863.6.8.1.1.2.7"
	stackActive    = "1"
	tplinkLAGLabel = "LAG"
)

// Values of dot1dStpPortState and dot1dStpPortEnable.
const (
	stpDisabled     = "1"
	stpBlocking     = "2"
	stpBroken       = "6"
	stpPortDisabled = "2"
	defaultLoopWait = 10 * time.Second
	leastLoopWait   = time.Second
	mostLoopWait    = 5 * time.Minute
	defaultStorm    = 500
	// defaultMulticast is lower than a broadcast storm: every host takes mDNS and SSDP, and IGMP loads the
	// switches, so a multicast storm hurts at fewer frames a second.
	defaultMulticast = 200
	defaultReflected = 10
	mostRate         = 1_000_000
	// flapReadings are the readings of a forwarding table that tell a MAC address that keeps moving from one that
	// moved once. In a loop each finds the address on either port, so it seems to stay one time in four.
	flapReadings = 2
	// reflectedShare is how near the broadcast a port sends back must come to what it receives for a
	// reflection: in a real one, an access port took 26 broadcasts a second and gave back 27.
	reflectedShare = 0.9
	paramInterval  = "interval"
	paramStorm     = "storm"
	paramMulticast = "multicast"
	paramReflected = "reflection"
	paramPorts     = "ports"
)

// Kinds of findings of loop-audit.
const (
	kindStorm       = "storm"
	kindMulticast   = "multicast-storm"
	kindReflection  = "reflection"
	kindMACFlap     = "mac-flap"
	kindOwnMAC      = "own-mac"
	kindTopology    = "topology"
	kindSTPBroken   = "stp-broken"
	kindSTPOff      = "stp-off"
	kindSTPBlocking = "stp-blocking"
	kindHostBridge  = "host-bridge"
	// kindLLDPBridge is an LLDP neighbor that advertises itself as a bridge or a router on an access port.
	kindLLDPBridge = "lldp-bridge"
)

var errNoAnswer = errors.New("no answer")

// stpName names a state of dot1dStpPortState.
func stpName(state string) string {
	names := []string{"disabled", "blocking", "listening", "learning", "forwarding", "broken"}

	number, err := strconv.Atoi(state)
	if err != nil || number < 1 || number > len(names) {
		return noValue
	}

	return names[number-1]
}

// loopCounters are the counters sampled on every bridge port: broadcast in and out, multicast in and out.
func loopCounters() []string {
	return []string{ifHCInBroadcastPkts, ifHCOutBroadcastPkts, ifHCInMulticastPkts, ifHCOutMulticastPkts}
}

func (f *functions) loopAuditSpec() *action.Spec {
	return spec("loop-audit", "Audit the switches for network loops, read only, by SNMP: it never changes the "+
		"spanning tree or the loop detection of a switch. It reads every switch you may read twice, interval "+
		"apart, and reports as alerts a port taking storm broadcasts or multicast multicasts a "+
		"second or more (multicast-storm: mDNS, SSDP or IGMP flooding), a port without an LLDP "+
		"neighbor that sends back nearly as many broadcasts as it receives (reflection, the mark of a loop "+
		"behind it), a MAC address that keeps moving between ports (mac-flap), a MAC address of this "+
		"host learned on another port than the way toward it (own-mac: global.lan.uplinks, an LLDP neighbor, "+
		"or the first port seen), a topology change during the interval, a broken STP port and a spanning tree "+
		"root other than global.lan.stp_root (stp-root: a switch of the configuration or a MAC address; the "+
		"root each switch reports is noted), or than the root global.lan.stp_instance_roots names for an MSTP "+
		"instance (IEEE8021-MSTP-MIB, where a switch gives it), and an LLDP neighbor that advertises itself "+
		"as a bridge or a router on a port global.lan.uplinks and shared_ports do not list, but the switches "+
		"read and phones "+
		"(lldp-bridge); as warnings STP off on ports that are up, a topology change within recent, a "+
		"bridge of this host with STP off and two ports or more, and a mac-flap of devices that change access "+
		"point: when an address moved it reads that switch twice more, up to 10s apart.",
		f.loopAudit,
		slices.Concat(switchSelection(), []action.Param{
			param(paramInterval, action.String, false, "Time between the two readings (default 10s, 1s to 5m)."),
			param(paramStorm, action.Integer, false, "Broadcasts a second a port may take before it is a storm "+
				"(default 500)."),
			param(paramMulticast, action.Integer, false, "Multicasts a second a port may take before it is a "+
				"multicast storm (default 200)."),
			param(paramReflected, action.Integer, false, "Broadcasts a second a port must send back, near what it "+
				"receives, for a reflection (default 10)."),
			param(paramRecent, action.String, false, "How recent a topology change is a warning (default 1h, 1m "+
				"to 168h)."),
			param(paramPorts, action.Boolean, false, "List every port: state, STP and broadcast and multicast a "+
				"second in and out."),
			switchesAsked(),
		}, reportParams(), []action.Param{warningsParam()})...,
	)
}

// loopSettings are the thresholds of a run.
type loopSettings struct {
	// known tells the stations the configuration knows.
	known                        func(ip, mac string) bool
	interval, recent             time.Duration
	storm, multicast, reflection float64
}

func loopSettingsOf(req *action.Request) (loopSettings, error) {
	settings := loopSettings{known: nil, interval: 0, recent: 0, storm: 0, multicast: 0, reflection: 0}

	interval, err := duration(req, paramInterval, defaultLoopWait, leastLoopWait, mostLoopWait)
	if err != nil {
		return settings, err
	}

	storm, err := bounded(req, paramStorm, defaultStorm, mostRate)
	if err != nil {
		return settings, err
	}

	multicast, err := bounded(req, paramMulticast, defaultMulticast, mostRate)
	if err != nil {
		return settings, err
	}

	reflection, err := bounded(req, paramReflected, defaultReflected, mostRate)
	if err != nil {
		return settings, err
	}

	settings.interval, settings.storm, settings.reflection = interval, float64(storm), float64(reflection)
	settings.multicast = float64(multicast)

	return settings, nil
}

// loopSample is one reading of the counters of a switch, by OID, and when it started.
type loopSample struct {
	at     time.Time
	values map[string]snmpclient.Variable
}

// loopSwitch is what loop-audit read from one switch.
type loopSwitch struct {
	found bridge
	// stp holds dot1dStpPortEnable and dot1dStpPortState by bridge port, and up the interfaces that are up.
	stp map[int][2]string
	up  map[int]bool
	// missing is why a table or the counters of a reading were not read whole.
	missing error
	// instances are the roots of the MSTP instances, which mstp tells the switch gives.
	instances     map[int]bridgeID
	name          string
	first, second loopSample
	later         []sighting
	// again are the readings after later, taken only when a move may be a loop. One that failed is empty.
	again [][]sighting
	mstp  bool
}

// loopReport is the JSON object of loop-audit.
type loopReport struct {
	loopPorts
	lanReport
}

// loopPorts are the ports loop-audit read.
type loopPorts struct {
	Ports []loopPort `json:"ports"`
}

// loopPort is one bridge port with its rates a second; Rates is false when the counters were not read.
type loopPort struct {
	Switch       string  `json:"switch"`
	Port         string  `json:"port"`
	State        string  `json:"state"`
	STP          string  `json:"stp"`
	Neighbor     string  `json:"neighbor,omitempty"`
	BroadcastIn  float64 `json:"broadcast_in"`
	BroadcastOut float64 `json:"broadcast_out"`
	MulticastIn  float64 `json:"multicast_in"`
	MulticastOut float64 `json:"multicast_out"`
	Rates        bool    `json:"rates"`
}

func (f *functions) loopAudit(ctx context.Context, req *action.Request) error {
	settings, err := loopSettingsOf(req)
	if err != nil {
		return err
	}

	scope, err := f.scope(req)
	if err != nil {
		return err
	}

	settings.recent, settings.known = scope.recent, scope.known

	read, err := f.readLoops(ctx, req, &settings)
	if err != nil {
		return err
	}

	notes := &noter{req: req, notes: []string{}}
	now := f.now()
	all := []finding{}
	ports := []loopPort{}

	var unanswered []string

	for index := range read {
		if read[index].found.err != nil || read[index].found.lldpErr != nil || read[index].missing != nil ||
			read[index].lost() {
			unanswered = append(unanswered, read[index].name)
		}

		checked, found := read[index].check(&settings, notes, now)
		ports = append(ports, checked...)
		all = append(all, found...)
	}

	all = append(all, rootFindings(read, &req.Config.Global.LAN, notes, now)...)
	all = append(all, instanceRootFindings(read, &req.Config.Global.LAN, notes, now)...)
	all = append(all, bridgeFindings(read, unreadSwitches(req, read), &req.Config.Global.LAN, now)...)

	err = updateState(req.State(), func(state *lanState) {
		all = append(all, ownPortFindings(state, read, scope, req.Config.Global.LAN.Uplinks, now)...)
	})
	if err != nil {
		return err
	}

	report := &loopReport{
		Ports:     ports,
		lanReport: f.settle("loop-audit", append(all, f.hostBridges(now)...), unanswered),
	}

	report.Unchecked = loopUnchecked(read)

	return report.finish(ctx, req, report, notes, func() error { return printPorts(req, report.Ports) }, stateFile)
}

// A single forwarding table can show a MAC address of this host. A move needs two readings of the same switch.
func loopUnchecked(read []loopSwitch) []string {
	var unchecked []string

	if !slices.ContainsFunc(read, func(item loopSwitch) bool { return len(item.later) > 0 }) {
		unchecked = append(unchecked, kindMACFlap)
	}

	if !slices.ContainsFunc(read, func(item loopSwitch) bool { return len(item.found.macs) > 0 }) {
		unchecked = append(unchecked, kindOwnMAC)
	}

	// The counters of an agent that restarted start again from 0, so a storm of its switch does not show.
	if slices.ContainsFunc(read, func(item loopSwitch) bool {
		_, restarted := item.elapsed()

		return restarted
	}) {
		unchecked = append(unchecked, kindStorm, kindMulticast, kindReflection)
	}

	return unchecked
}

// readLoops reads every switch twice, interval apart, and again the tables that show a move which may be a loop. A
// switch that does not answer the first reading is left out with a note; none answering is a failure.
func (f *functions) readLoops(ctx context.Context, req *action.Request, settings *loopSettings) ([]loopSwitch, error) {
	switches, err := switchMembers(req)
	if err != nil {
		return nil, err
	}

	secret, err := req.SNMPCommunity()
	if err != nil {
		return nil, err
	}

	workers, err := locateParallel().workers(req)
	if err != nil {
		return nil, err
	}

	options := &snmpclient.Options{Community: secret, Timeout: fleetTimeout, Retries: 1, Port: 0}
	readers := make([]switchReader, len(switches))
	read := make([]loopSwitch, len(switches))

	forEach(ctx, len(switches), workers, func(index int) {
		readers[index] = f.openSwitch(req, switches[index], options)
		read[index] = f.firstReading(ctx, &readers[index], switches[index].name)
	})

	err = f.wait(ctx, settings.interval)
	if err != nil {
		return nil, fmt.Errorf("loop-audit: %w", err)
	}

	forEach(ctx, len(switches), workers, func(index int) {
		if read[index].found.err == nil {
			f.secondReading(ctx, &readers[index], &read[index])
		}
	})

	err = f.readAgain(ctx, readers, read, workers, settings)
	if err != nil {
		return nil, fmt.Errorf("loop-audit: %w", err)
	}

	if ctx.Err() != nil {
		return nil, fmt.Errorf("loop-audit: %w", ctx.Err())
	}

	if !slices.ContainsFunc(read, func(item loopSwitch) bool { return item.found.err == nil }) {
		return nil, fmt.Errorf("%w: no switch answered: %w", errNoAnswer, read[0].found.err)
	}

	return read, nil
}

// firstReading reads the bridge, the spanning tree, the state of the interfaces and the counters.
func (f *functions) firstReading(ctx context.Context, reader *switchReader, name string) loopSwitch {
	client := reader.agent

	item := loopSwitch{
		first: loopSample{at: time.Time{}, values: nil}, second: loopSample{at: time.Time{}, values: nil},
		found: readBridge(ctx, reader, netip.Addr{}), stp: map[int][2]string{}, up: map[int]bool{}, missing: nil,
		later: nil, again: nil, name: name, instances: nil, mstp: false,
	}
	if item.found.err != nil {
		return item
	}

	treeErr := item.readTree(ctx, client)

	var mstpErr, countErr error

	item.instances, item.mstp, mstpErr = mstpRoots(ctx, client)
	item.first, countErr = f.sample(ctx, client, item.found.interfaces)
	item.missing = firstError(treeErr, mstpErr, countErr)

	return item
}

// readTree reads the state of the ports in the spanning tree and of the interfaces. An agent that gives none of
// them answers with empty tables: an error is one that stopped answering, whose ports would seem to be down.
func (s *loopSwitch) readTree(ctx context.Context, client snmpclient.Agent) error {
	agent := snmpclient.Unordered(client)
	enable, enableErr := column(ctx, agent, stpPortEnable)
	state, stateErr := column(ctx, agent, stpPortState)
	operational, upErr := column(ctx, agent, ifOperStatus)

	for index, value := range state {
		port, err := strconv.Atoi(index)
		if err == nil {
			s.stp[port] = [2]string{enable[index], value}
		}
	}

	for index, value := range operational {
		ifIndex, err := strconv.Atoi(index)
		if err == nil {
			s.up[ifIndex] = value == statusUp
		}
	}

	var membersErr error

	for port := range s.stp {
		if s.up[s.found.interfaces[port]] && s.stpOff(port) {
			var members map[int]int

			members, membersErr = aggregated(ctx, client, &s.found, []string{ifStackStatus})
			if membersErr == nil {
				s.found.members = members
			}

			break
		}
	}

	return firstError(enableErr, stateErr, upErr, membersErr)
}

// secondReading reads again the counters and the forwarding table, interval after the first reading.
func (f *functions) secondReading(ctx context.Context, reader *switchReader, item *loopSwitch) {
	var countErr, tableErr error

	item.second, countErr = f.sample(ctx, reader.agent, item.found.interfaces)

	// A table the first reading did not take, missing or wrong, would only bring wrong ports.
	if len(item.found.macs) > 0 {
		item.later, tableErr = forwarding(ctx, reader, item.found.interfaces)
	}

	item.missing = firstError(item.missing, countErr, tableErr)
}

// readAgain reads the forwarding tables that show a move which may be a loop flapReadings times more.
func (f *functions) readAgain(
	ctx context.Context, readers []switchReader, read []loopSwitch, workers int, settings *loopSettings,
) error {
	var doubtful []int

	for index := range read {
		if slices.ContainsFunc(read[index].moves(), func(move macMove) bool { return move.doubtful(settings) }) {
			doubtful = append(doubtful, index)
		}
	}

	if len(doubtful) == 0 {
		return nil
	}

	for range flapReadings {
		err := f.wait(ctx, min(settings.interval, defaultLoopWait))
		if err != nil {
			return err
		}

		forEach(ctx, len(doubtful), workers, func(position int) {
			index := doubtful[position]
			item := &read[index]

			// A table that could not be read shows no address where it was, so the move stays an alert.
			table, tableErr := forwarding(ctx, &readers[index], item.found.interfaces)
			if tableErr != nil {
				table = nil
			}

			item.again = append(item.again, table)
		})
	}

	return nil
}

// sample reads the uptime, the topology changes and the counters of the interfaces of the bridge ports. The
// objects an agent does not have, or refuses to give, stay unknown; the error is of one that does not answer.
func (f *functions) sample(
	ctx context.Context, client snmpclient.Agent, interfaces map[int]int,
) (loopSample, error) {
	var missing error

	result := loopSample{at: f.now(), values: map[string]snmpclient.Variable{}}
	counters := loopCounters()
	oids := make([]string, 0, 6+len(interfaces)*len(counters)) //nolint:mnd // The six below.
	oids = append(oids, sysUpTime, stpTopChanges, stpSinceChange, stpDesignatedRoot, baseBridgeAddress,
		lldpLocChassisID)

	for _, ifIndex := range slices.Sorted(maps.Values(interfaces)) {
		for _, root := range counters {
			oids = append(oids, root+"."+strconv.Itoa(ifIndex))
		}
	}

	for chunk := range slices.Chunk(oids, getChunk) {
		variables, err := client.Get(ctx, chunk...)
		if err != nil && !errors.Is(err, snmpclient.ErrAgent) {
			missing = firstError(missing, err)
		}

		for _, variable := range variables {
			result.values["."+variable.OID] = variable
		}
	}

	return result, missing
}

// check returns the ports of one switch and what they show: storms, reflections, MAC addresses that moved,
// the spanning tree and its topology changes.
func (s *loopSwitch) check(settings *loopSettings, notes *noter, now time.Time) ([]loopPort, []finding) {
	if s.found.err != nil {
		notes.notef("no answer from %s: %v", s.name, s.found.err)

		return nil, nil
	}

	switch {
	case s.lost():
		notes.notef("no answer from %s to the second reading: its rates, topology changes and spanning tree root "+
			"are not read", s.name)
	case s.missing != nil:
		notes.notef("%s was not read whole, so a problem of it may be missing: %v", s.name, s.missing)
	}

	if s.found.lldpErr != nil {
		notes.notef("%s", lldpNote(s.name, &s.found, "reflections and the ports of this host are not checked"))
	}

	elapsed, restarted := s.elapsed()
	if restarted {
		notes.notef("%s: the agent restarted during the interval: rates not measured", s.name)
	}

	ports := make([]loopPort, 0, len(s.found.interfaces))
	found := []finding{}

	for _, number := range slices.Sorted(maps.Keys(s.found.interfaces)) {
		port := s.port(number, elapsed, restarted)
		ports = append(ports, port)
		found = append(found, rateFindings(&port, settings, now)...)
	}

	measured := slices.ContainsFunc(ports, func(port loopPort) bool { return port.Rates })
	if len(ports) > 0 && !measured && !restarted && s.missing == nil && !s.lost() {
		notes.notef("%s: no broadcast and multicast counters: storms and reflections are not checked", s.name)
	}

	found = append(found, s.flaps(settings, notes, now)...)
	found = append(found, s.stpFindings(notes, now)...)

	return ports, append(found, s.topology(settings.recent, restarted, now)...)
}

// lost tells whether the switch answered the first reading but not the second, as one a storm overloads
// may: what the second tells is missing, so the run must not count as one that saw no problem.
func (s *loopSwitch) lost() bool {
	_, first := s.first.values[sysUpTime]
	_, second := s.second.values[sysUpTime]

	return first && !second
}

// elapsed is the time between the two readings, and whether the agent restarted between them.
func (s *loopSwitch) elapsed() (time.Duration, bool) {
	first, firstOK := s.first.values[sysUpTime]
	second, secondOK := s.second.values[sysUpTime]
	_, grew := snmpclient.Increase(first, second)

	return s.second.at.Sub(s.first.at), firstOK && secondOK && !grew
}

// port describes one bridge port, with its rates when both readings have them.
func (s *loopSwitch) port(number int, elapsed time.Duration, restarted bool) loopPort {
	ifIndex := s.found.interfaces[number]
	stp := s.stp[number]
	result := loopPort{
		Switch:       s.name,
		Port:         portName(s.found.ports, number),
		State:        map[bool]string{true: "up", false: "down"}[s.up[ifIndex]],
		STP:          stpName(stp[1]),
		Neighbor:     s.neighbor(number),
		BroadcastIn:  0,
		BroadcastOut: 0,
		MulticastIn:  0,
		MulticastOut: 0,
		Rates:        false,
	}

	if restarted || elapsed <= 0 {
		return result
	}

	counters := loopCounters()
	rates := make([]float64, 0, len(counters))

	for _, root := range counters {
		oid := root + "." + strconv.Itoa(ifIndex)

		grown, known := snmpclient.Increase(s.first.values[oid], s.second.values[oid])
		if !known {
			return result
		}

		rates = append(rates, float64(grown)/elapsed.Seconds())
	}

	result.BroadcastIn, result.BroadcastOut, result.MulticastIn, result.MulticastOut = rates[0], rates[1], rates[2],
		rates[3]
	result.Rates = true

	return result
}

// neighbor names the LLDP neighbors of a port, which counts as a link between switches while they are not read.
func (s *loopSwitch) neighbor(number int) string {
	if s.found.lldpErr != nil {
		return "not read"
	}

	return strings.Join(peersOn(&s.found, number, ""), ", ")
}

// rateFindings tells a storm and a multicast storm on a port, and a reflection on a port without an LLDP
// neighbor.
func rateFindings(port *loopPort, settings *loopSettings, now time.Time) []finding {
	found := []finding{}
	if !port.Rates {
		return found
	}

	item := finding{
		At: now, Severity: severityAlert, Kind: kindStorm, IP: "", MAC: "", Previous: "", Interface: "",
		Where:  port.Switch + " " + port.Port,
		Detail: fmt.Sprintf("%.1f broadcasts/s in, %.1f out", port.BroadcastIn, port.BroadcastOut),
	}

	if port.BroadcastIn >= settings.storm {
		found = append(found, item)
	}

	// The counters do not tell the group: mDNS, SSDP and IGMP are the usual ones.
	if port.MulticastIn >= settings.multicast {
		multicast := item
		multicast.Kind = kindMulticast
		multicast.Detail = fmt.Sprintf("%.1f multicasts/s in, %.1f out, such as mDNS, SSDP or IGMP", port.MulticastIn,
			port.MulticastOut)
		found = append(found, multicast)
	}

	low, high := min(port.BroadcastIn, port.BroadcastOut), max(port.BroadcastIn, port.BroadcastOut)
	if port.Neighbor == "" && low >= settings.reflection && low >= reflectedShare*high {
		item.Kind = kindReflection
		found = append(found, item)
	}

	return found
}

// bridgeFindings reports, as lldp-bridge, an LLDP neighbor that advertises itself as a bridge or a router on a
// port global.lan.uplinks and shared_ports do not list: a switch or a router plugged into an access port,
// which can loop the LAN or take its traffic, or a device that speaks LLDP so the port looks like an uplink.
// The switches loop-audit read are no finding, by the chassis ID or bridge address each gives, and neither is
// a phone, whose built-in switch serves the computer behind it. The neighbor may also be one of unread, the
// switches of the configuration that were not read, which the finding tells.
func bridgeFindings(read []loopSwitch, unread []string, lan *config.LAN, now time.Time) []finding {
	known := knownChassis(read)
	allowed := slices.Concat(lan.Uplinks, lan.SharedPorts)
	found := []finding{}

	for index := range read {
		item := &read[index]

		for _, peer := range item.found.neighbors {
			name := portName(item.found.ports, peer.local)
			if !forwards(&peer) || known[peer.chassis] || known[peer.chassisID] ||
				listedPort(allowed, item.name, name, peer.local) {
				continue
			}

			bridge := finding{
				At: now, Severity: severityAlert, Kind: kindLLDPBridge, IP: "", MAC: peer.chassis, Previous: "",
				Interface: "", Where: item.name + " " + name,
				Detail: fmt.Sprintf("%s %s advertises itself by LLDP as %s, on a port global.lan.uplinks and "+
					"shared_ports do not list", peer.system, peer.port, listed(peer.capabilities)),
			}

			if len(unread) > 0 {
				bridge.Detail += "; it may be " + strings.Join(unread, " or ") + ", not read"
			}

			found = append(found, bridge)
		}
	}

	return found
}

// unreadSwitches are the switches of the configuration the caller may read whose identity this run does not have.
func unreadSwitches(req *action.Request, read []loopSwitch) []string {
	return slices.DeleteFunc(req.Config.Names(), func(name string) bool {
		device, err := req.Config.Device(name)

		return err != nil || device.Disabled || device.Type != config.KindSwitch || !req.Reads(device) ||
			slices.ContainsFunc(read, func(item loopSwitch) bool { return item.name == name && item.found.err == nil })
	})
}

// knownChassis are the chassis IDs and bridge addresses the switches read give of themselves: the MAC addresses, and
// the chassis IDs as given, for those that are none.
func knownChassis(read []loopSwitch) map[string]bool {
	known := map[string]bool{}

	for index := range read {
		for _, sample := range []loopSample{read[index].first, read[index].second} {
			for _, oid := range []string{lldpLocChassisID, baseBridgeAddress} {
				if mac, isMAC := chassisMAC(sample.values[oid]); isMAC {
					known[mac] = true
				}
			}

			if id := sample.values[lldpLocChassisID].Value; id != "" {
				known[id] = true
			}
		}
	}

	return known
}

// forwards tells a neighbor that turned on bridging or routing, but a phone.
func forwards(peer *neighbor) bool {
	return (slices.Contains(peer.capabilities, capabilityBridge) ||
		slices.Contains(peer.capabilities, capabilityRouter)) &&
		!slices.Contains(peer.capabilities, capabilityTelephone)
}

// macMove is a MAC address the first two readings of a forwarding table put on different ports.
type macMove struct {
	seen sighting
	// from is the port of the first reading.
	from int
}

// doubtful tells that a move may be a loop or a station that changed access point, which more readings tell apart.
// Phones make up their MAC address and roam, so theirs alone is no loop. Virtual machines and hosts have made-up
// ones too, which another station may steal: one move of those of QEMU and those the configuration knows is enough.
func (m macMove) doubtful(settings *loopSettings) bool {
	_, assigned := prefixOf(m.seen.mac)

	return assigned && !m.guarded(settings)
}

func (m macMove) guarded(settings *loopSettings) bool {
	return strings.HasPrefix(m.seen.mac, qemuPrefix) || settings.known("", m.seen.mac)
}

// moves are the MAC addresses the second reading puts on another port. A table that puts them on wrong ones has none.
func (s *loopSwitch) moves() []macMove {
	if s.found.aggregate != "" {
		return nil
	}

	before := map[[2]string]int{}
	for _, seen := range s.found.macs {
		before[[2]string{seen.vlan, seen.mac}] = seen.port
	}

	var moves []macMove

	for _, seen := range s.later {
		port, known := before[[2]string{seen.vlan, seen.mac}]
		if known && port != seen.port {
			moves = append(moves, macMove{seen: seen, from: port})
		}
	}

	return moves
}

// stayed tells that every reading after the move has the address on the port it moved to.
func (s *loopSwitch) stayed(seen sighting) bool {
	return len(s.again) > 0 && !slices.ContainsFunc(s.again, func(table []sighting) bool {
		return !slices.Contains(table, seen)
	})
}

// flaps reports the MAC addresses that moved between the readings of the forwarding table. A loop moves the
// addresses of all who speak, and keeps moving them, so it is a warning when only made-up ones moved and the
// others stayed where they moved to, as stations that change access point do.
func (s *loopSwitch) flaps(settings *loopSettings, notes *noter, now time.Time) []finding {
	found := []finding{}

	switch {
	case s.found.aggregate != "":
		notes.notef("%s: MAC flapping not checked", aggregateNote(s.name, &s.found))

		return found
	case s.missing != nil && len(s.later) == 0:
		return found
	case len(s.found.macs) == 0 || len(s.later) == 0:
		notes.notef("%s: no forwarding table by SNMP: MAC flapping not checked", s.name)

		return found
	}

	moves := s.moves()
	loop := slices.ContainsFunc(moves, func(move macMove) bool {
		return move.guarded(settings) || move.doubtful(settings) && !s.stayed(move.seen)
	})

	for _, move := range moves {
		item := finding{
			At:        now,
			Severity:  severityAlert,
			Kind:      kindMACFlap,
			IP:        "",
			MAC:       move.seen.mac,
			Previous:  "",
			Interface: "",
			Where:     s.name + " " + portName(s.found.ports, move.seen.port),
			Detail:    "was on " + portName(s.found.ports, move.from) + " a moment before",
		}

		switch {
		case loop:
		case move.doubtful(settings):
			item.Severity = severityWarning
			item.Detail += "; it stayed there, as a device that changes access point"
		default:
			item.Severity = severityWarning
			item.Detail += "; random or locally administered MAC address, as of a phone that changes access point"
		}

		found = append(found, item)
	}

	return found
}

// stpFindings tells broken and blocking ports, and sums up the ports that are up with STP off.
func (s *loopSwitch) stpFindings(notes *noter, now time.Time) []finding {
	found := []finding{}

	if len(s.stp) == 0 {
		if s.missing == nil {
			notes.notef("%s: no spanning tree by SNMP", s.name)
		}

		return found
	}

	var off, upPorts []string

	for _, number := range slices.Sorted(maps.Keys(s.stp)) {
		state := s.stp[number][1]
		name := portName(s.found.ports, number)
		item := finding{
			At: now, Severity: severityAlert, Kind: kindSTPBroken, IP: "", MAC: "", Previous: "", Interface: "",
			Where: s.name + " " + name, Detail: "",
		}

		switch state {
		case stpBroken:
			found = append(found, item)
		case stpBlocking:
			item.Severity, item.Kind, item.Detail = severityInfo, kindSTPBlocking, "STP cuts a redundant link here"
			found = append(found, item)
		}

		// A port whose link is down reads disabled even where STP runs.
		if s.up[s.found.interfaces[number]] {
			upPorts = append(upPorts, name)

			if s.stpOff(number) && !s.aggregateRuns(number) {
				off = append(off, name)
			}
		}
	}

	if len(off) > 0 {
		found = append(found, finding{
			At: now, Severity: severityWarning, Kind: kindSTPOff, IP: "", MAC: "", Previous: "", Interface: "",
			Where:  s.name,
			Detail: fmt.Sprintf("STP off on %d of %d ports that are up: nothing stops a loop", len(off), len(upPorts)),
		})
	}

	return found
}

// stpOff tells whether STP is off on a bridge port.
func (s *loopSwitch) stpOff(port int) bool {
	return s.stp[port][0] == stpPortDisabled || s.stp[port][1] == stpDisabled
}

// firstError is the first of several readings that failed, enough to tell why one is not whole.
func firstError(errs ...error) error {
	for _, err := range errs {
		if err != nil {
			return err
		}
	}

	return nil
}

// aggregateRuns tells whether a bridge port belongs to a link aggregation on which STP runs: there STP
// covers the members, which agents such as a TP-Link SG3428 read as off.
func (s *loopSwitch) aggregateRuns(port int) bool {
	aggregate, member := s.found.members[port]
	_, known := s.stp[aggregate]

	return member && known && !s.stpOff(aggregate)
}

// aggregated maps the bridge ports that belong to a link aggregation to the bridge port of the aggregation,
// by ifStackTable, else by the LAG column of TP-Link. Without either it is empty. Roots are the subtrees of
// ifStackStatus to read: the whole column, or that of each interface that may be an aggregation.
func aggregated(ctx context.Context, client snmpclient.Agent, found *bridge, roots []string) (map[int]int, error) {
	agent := snmpclient.Unordered(client)
	byIndex := map[int]int{}

	for port, ifIndex := range found.interfaces {
		byIndex[ifIndex] = port
	}

	stack := map[string]string{}

	for _, root := range roots {
		rows, err := column(ctx, agent, root)
		if err != nil {
			return nil, err
		}

		higher := strings.TrimPrefix(strings.TrimPrefix(root, ifStackStatus), ".")
		for index, status := range rows {
			stack[strings.TrimPrefix(higher+"."+index, ".")] = status
		}
	}

	if members := stacked(stack, byIndex); len(members) > 0 {
		return members, nil
	}

	channels := portChannels(found.ports)
	if len(channels) == 0 {
		return map[int]int{}, nil
	}

	lags, err := column(ctx, agent, tplinkPortLAG)
	if err != nil {
		return nil, err
	}

	return labelled(lags, channels, byIndex), nil
}

// portChannels are the bridge ports named as a link aggregation of TP-Link, "port-channel 1", by their number.
func portChannels(ports map[int]string) map[string]int {
	channels := map[string]int{}

	for port, name := range ports {
		if number, channel := strings.CutPrefix(strings.ToLower(name), "port-channel"); channel {
			channels[strings.TrimSpace(number)] = port
		}
	}

	return channels
}

// stacked reads the members of each aggregation from ifStackStatus, by higher and lower ifIndex, where both
// are bridge ports.
func stacked(stack map[string]string, byIndex map[int]int) map[int]int {
	members := map[int]int{}

	for index, status := range stack {
		higher, lower, _ := strings.Cut(index, ".")
		upper, errUpper := strconv.Atoi(higher)
		under, errUnder := strconv.Atoi(lower)
		aggregate, isPort := byIndex[upper]
		member, isMember := byIndex[under]

		if status == stackActive && errUpper == nil && errUnder == nil && isPort && isMember {
			members[member] = aggregate
		}
	}

	return members
}

// labelled reads the members of each aggregation from the LAG column of TP-Link, by ifIndex, which names
// "LAG1" the aggregation of port-channel 1.
func labelled(lags map[string]string, channels map[string]int, byIndex map[int]int) map[int]int {
	members := map[int]int{}

	for index, lag := range lags {
		number, isLAG := strings.CutPrefix(lag, tplinkLAGLabel)
		ifIndex, err := strconv.Atoi(index)
		member, isPort := byIndex[ifIndex]
		aggregate, known := channels[number]

		if isLAG && err == nil && isPort && known {
			members[member] = aggregate
		}
	}

	return members
}

// topology tells a change of the spanning tree during the interval, and a recent one. An agent that restarted
// counts its changes from 0 again.
func (s *loopSwitch) topology(recent time.Duration, restarted bool, now time.Time) []finding {
	item := finding{
		At: now, Severity: severityAlert, Kind: kindTopology, IP: "", MAC: "", Previous: "", Interface: "",
		Where: s.name, Detail: "the spanning tree changed during the interval",
	}

	grown, known := snmpclient.Increase(s.first.values[stpTopChanges], s.second.values[stpTopChanges])
	if known && grown > 0 && !restarted {
		return []finding{item}
	}

	changes, err := strconv.ParseUint(s.second.values[stpTopChanges].Value, 10, 64)
	ticks, ticksErr := strconv.ParseInt(s.second.values[stpSinceChange].Value, 10, 64)
	since := time.Duration(ticks) * time.Second / ticksPerSec

	if err == nil && ticksErr == nil && changes > 0 && since <= recent {
		item.Severity, item.Detail = severityWarning, fmt.Sprintf("the spanning tree changed %s ago (%d changes "+
			"since the switch started)", since.Round(time.Second), changes)

		return []finding{item}
	}

	return []finding{}
}

// ownPortFindings tells a MAC address of this host learned on another port than the way toward it: a port
// with an LLDP neighbor, an uplink of the configuration, or the port where it was first found, which the
// state keeps.
func ownPortFindings(state *lanState, read []loopSwitch, scope *lanScope, uplinks []config.Uplink,
	now time.Time,
) []finding {
	found := []finding{}

	for index := range read {
		item := &read[index]

		for mac, ports := range item.ownPorts(scope, uplinks) {
			found = append(found, state.ownPort(item.name, mac, ports, now)...)
		}
	}

	return found
}

// ownPort checks the ports where a switch learned a MAC address of this host against the one the state
// keeps. A first sighting on several ports at once may come from a loop, so it keeps no port: from then on
// every port but the uplinks of the configuration is a finding.
func (s *lanState) ownPort(name, mac string, ports []string, now time.Time) []finding {
	found := []finding{}
	known := slices.IndexFunc(s.OwnPorts, func(entry ownPort) bool { return entry.Switch == name && entry.MAC == mac })

	if known < 0 {
		entry := ownPort{Since: now, Switch: name, MAC: mac, Port: ""}
		if len(ports) == 1 {
			entry.Port = ports[0]
		}

		s.OwnPorts = append(s.OwnPorts, entry)
		known = len(s.OwnPorts) - 1
	}

	detail := "a MAC address of this host, on a port that is not the way toward it: a loop, or someone using it"
	if s.OwnPorts[known].Port == "" {
		detail = "a MAC address of this host, which the first run found on several ports: a loop, or someone " +
			"using it; global.lan.uplinks names the way toward this host"
	}

	for _, port := range ports {
		if s.OwnPorts[known].Port != port {
			found = append(found, finding{
				At: now, Severity: severityAlert, Kind: kindOwnMAC, IP: "", MAC: mac, Previous: "", Interface: "",
				Where: name + " " + port, Detail: detail,
			})
		}
	}

	return found
}

// ownPorts lists, by MAC address of this host, the ports of the switch that learned it in either reading,
// but those with an LLDP neighbor and the uplinks of the configuration.
func (s *loopSwitch) ownPorts(scope *lanScope, uplinks []config.Uplink) map[string][]string {
	ports := map[string][]string{}

	if s.found.err != nil || s.found.lldpErr != nil {
		return ports
	}

	for _, seen := range slices.Concat(s.found.macs, s.later) {
		name := portName(s.found.ports, seen.port)
		uplink := listedPort(uplinks, s.name, name, seen.port)

		if scope.ownMACs[seen.mac] && !uplink && len(peersOn(&s.found, seen.port, "")) == 0 &&
			!slices.Contains(ports[seen.mac], name) {
			ports[seen.mac] = append(ports[seen.mac], name)
		}
	}

	return ports
}

// hostBridges tells the bridges of this host with STP off and two ports or more, which a loop between them
// would flood; sysfs is read from the root f.sys.
func (f *functions) hostBridges(now time.Time) []finding {
	found := []finding{}

	root, err := os.OpenRoot(f.sys)
	if err != nil {
		return found
	}

	defer func() { _ = root.Close() }() //nolint:errcheck // Read only.

	devices, _ := fs.ReadDir(root.FS(), "class/net") //nolint:errcheck // No bridges to tell of.

	for _, device := range devices {
		dir := path.Join("class/net", device.Name())

		state, err := fs.ReadFile(root.FS(), path.Join(dir, "bridge", "stp_state"))
		if err != nil || strings.TrimSpace(string(state)) != "0" {
			continue
		}

		members, _ := fs.ReadDir(root.FS(), path.Join(dir, "brif")) //nolint:errcheck // No ports is fine.
		if len(members) >= severalAddresses {
			names := make([]string, 0, len(members))
			for _, member := range members {
				names = append(names, member.Name())
			}

			found = append(found, finding{
				At: now, Severity: severityWarning, Kind: kindHostBridge, IP: "", MAC: "", Previous: "",
				Interface: device.Name(), Where: thisHost,
				Detail: "STP off on a bridge of " + strings.Join(names, ", "),
			})
		}
	}

	return found
}

// printPorts lists the ports with their rates, when asked.
func printPorts(req *action.Request, ports []loopPort) error {
	if !req.Args.Bool(paramPorts) {
		return nil
	}

	rows := make([][]string, 0, 1+len(ports))
	rows = append(rows, []string{
		headSwitch, "PORT", headState, "STP", "BCAST IN/S", "BCAST OUT/S", "MCAST IN/S", "MCAST OUT/S", "NEIGHBOR",
	})

	for _, port := range ports {
		rows = append(rows, append([]string{port.Switch, port.Port, port.State, port.STP}, slices.Concat(
			rateCells(port), []string{cmp.Or(port.Neighbor, noValue)},
		)...))
	}

	return uniform.PrintTable(req, rows)
}

func rateCells(port loopPort) []string {
	if !port.Rates {
		return []string{noValue, noValue, noValue, noValue}
	}

	cells := make([]string, 0, len(loopCounters()))
	for _, rate := range []float64{port.BroadcastIn, port.BroadcastOut, port.MulticastIn, port.MulticastOut} {
		cells = append(cells, strconv.FormatFloat(rate, 'f', 1, 64))
	}

	return cells
}
