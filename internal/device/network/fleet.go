package network

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/switches/snmpports"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/device/ups"
	"github.com/inode64/netbrida/internal/transport/sipclient"
	"github.com/inode64/netbrida/internal/transport/snmpclient"
)

// OIDs the fleet summary reads; none of them needs a login.
const (
	sysUpTime     = ".1.3.6.1.2.1.1.3.0"
	ifType        = ".1.3.6.1.2.1.2.2.1.3"
	ifAdminStatus = ".1.3.6.1.2.1.2.2.1.7"
	ifOperStatus  = ".1.3.6.1.2.1.2.2.1.8"
	ifName        = ".1.3.6.1.2.1.31.1.1.1.1"
	ifAlias       = ".1.3.6.1.2.1.31.1.1.1.18"
	// PowerNet-MIB of APC: upsBasicBatteryStatus, upsAdvBatteryReplaceIndicator and upsBasicOutputStatus.
	apcBattery = ".1.3.6.1.4.1.318.1.1.1.2.1.1.0"
	apcReplace = ".1.3.6.1.4.1.318.1.1.1.2.2.4.0"
	apcOutput  = ".1.3.6.1.4.1.318.1.1.1.4.1.1.0"
	// UPS-MIB (RFC 1628): upsAlarmsPresent, the upsAlarmDescr column and the upsWellKnownAlarms it points to.
	upsAlarmsPresent = ".1.3.6.1.2.1.33.1.6.1.0"
	upsAlarmDescr    = ".1.3.6.1.2.1.33.1.6.2.1.2"
	upsWellKnown     = "1.3.6.1.2.1.33.1.6.3."
)

const (
	fleetAtOnce  = 8
	fleetMost    = 32
	fleetTimeout = 2 * time.Second
	ticksPerSec  = 100
	statusUp     = "1"
	// downShown is how many down ports a line names before it only counts the rest.
	downShown = 8
	// getChunk is how many OIDs one SNMP GET asks for; small agents refuse larger requests.
	getChunk = 20
)

// upsAlarms names the upsWellKnownAlarms of UPS-MIB, in order from 1.
func upsAlarms() []string {
	return []string{
		"battery bad", "on battery", "low battery", "depleted battery", "temperature bad", "input bad",
		"output bad", "output overload", "on bypass", "bypass bad", "output off as requested",
		"UPS off as requested", "charger failed", "UPS output off", "UPS system off", "fan failure",
		"fuse failure", "general fault", "diagnostic test failed", "communications lost", "awaiting power",
		"shutdown pending", "shutdown imminent", "test in progress",
	}
}

// fleetParallel is also the parallel parameter of inventory: both only ask by SNMP.
func fleetParallel() parallel { return parallel{fallback: fleetAtOnce, most: fleetMost} }

func (f *functions) fleetSpec() *action.Spec {
	return spec("fleet", "Summarize the devices in one line each, using the controller for UniFi: whether "+
		"they answer (SNMP, else their web port; phones by SIP OPTIONS on 5060 or their sip.port, with the model "+
		"and firmware they name), "+
		"family, uptime (sysUpTime), on switches the Ethernet ports up "+
		"and the ports with a description that are down while enabled, and on UPS cards any alarm "+
		"(PowerNet-MIB and UPS-MIB). The family of a device that does not name one in the configuration "+
		"comes from its web root page, as runs on it find it.", f.fleet,
		slices.Concat(deviceSelection(), []action.Param{
			fleetParallel().param("Devices asked"),
		}, reportParams())...,
	)
}

// selection are the parameters that choose the devices of a function that acts on several: names, narrowed
// by tags and, when typed, by type. plural names the devices, such as "devices" or "switches", and what one of them.
func selection(what, plural string, typed bool) []action.Param {
	params := []action.Param{
		param(paramDevices, action.Lines, false, "Names of the "+plural+", one per line (default every enabled "+what+
			" you may read)."),
		param(paramTag, action.Lines, false, "Only "+plural+" with every one of these tags of the configuration."),
	}

	if typed {
		params = append(params, param(paramType, action.String, false, "Only devices of this type: "+kindChoice()+
			"."))
	}

	return params
}

// kindChoice names the types of device as the type parameter takes them, the last one after "or".
func kindChoice() string {
	kinds := config.Kinds()
	names := make([]string, 0, len(kinds))

	for _, kind := range kinds {
		names = append(names, string(kind))
	}

	last := len(names) - 1

	return strings.Join(names[:last], ", ") + " or " + names[last]
}

// deviceSelection chooses the devices of a function that takes those of any type.
func deviceSelection() []action.Param { return selection("device", "devices", true) }

// switchSelection chooses the switches a function asks.
func switchSelection() []action.Param { return selection("switch", "switches", false) }

// member is a device of the fleet summary.
type member struct {
	device *config.Device
	name   string
}

// summary is what the fleet summary shows of one device.
type summary struct {
	state, family, uptime, detail string
	// portsDown counts the ports of a switch with a description that are down while enabled.
	portsDown int
	// alarm marks a UPS with an alarm, down a device that answers neither SNMP nor its web, and unread one whose
	// ports or alarms were asked and not told.
	alarm, down, unread bool
}

func (f *functions) fleet(ctx context.Context, req *action.Request) error {
	members, workers, err := fleetParallel().members(req)
	if err != nil {
		return err
	}

	notes := &noter{req: req, notes: []string{}} // JSON shows no notes as [], not null.

	// Without a community the summary still tells which devices answer, by their web port.
	options, err := agentOptions(req, members)
	if err != nil {
		notes.notef("no SNMP community (%v): reachability by web port only", err)
	}

	summaries := make([]summary, len(members))
	step := max(len(members)/statusSteps, 1)

	managed := uniFiReadings(ctx, req, members, "fleet")

	var finished atomic.Int64

	forEach(ctx, len(members), workers, func(index int) {
		if device, ok := managed[members[index].name]; ok {
			summaries[index] = device.summary(members[index].device.Family)
		} else {
			summaries[index] = f.summarize(ctx, req, members[index], options[index])
		}

		if done := finished.Add(1); done%int64(step) == 0 {
			req.Statusf("fleet: %d of %d devices", done, len(members))
		}
	})

	if ctx.Err() != nil {
		return fmt.Errorf("fleet: %w", ctx.Err())
	}

	return printFleet(req, notes, members, summaries)
}

// agentOptions are the SNMP options of each of members, with the community of its entry or else the global one.
// Those of a device without either have no community, and neither have those of a UniFi device, which its controller
// tells of. The error is that of the first device without one, for the functions that read them all.
func agentOptions(req *action.Request, members []member) ([]*snmpclient.Options, error) {
	var missing error

	options := make([]*snmpclient.Options, len(members))

	for index, item := range members {
		options[index] = &snmpclient.Options{Community: "", Timeout: fleetTimeout, Retries: 1, Port: 0}

		if item.device.Type == config.KindUniFi {
			continue
		}

		community, err := req.SNMPCommunityOf(item.device)
		if err != nil && missing == nil {
			missing = fmt.Errorf("%s: %w", item.name, err)
		}

		options[index].Community = community
	}

	return options, missing
}

func (p parallel) members(req *action.Request) ([]member, int, error) {
	workers, err := p.workers(req)
	if err != nil {
		return nil, 0, err
	}

	members, err := fleetMembers(req)

	return members, workers, err
}

func fleetMembers(req *action.Request) ([]member, error) {
	members, _, err := selectedMembers(req)
	if err == nil && len(members) == 0 {
		return nil, fmt.Errorf("%w: every selected device is disabled", action.ErrArguments)
	}

	return members, err
}

// Split the selection only after checking access and filters, so the list of skipped devices
// cannot reveal a name hidden from an MCP client.
func selectedMembers(req *action.Request) ([]member, []string, error) {
	matches, err := matchingMembers(req)
	if err != nil {
		return nil, nil, err
	}

	var disabled []string

	active := matches[:0]
	for _, item := range matches {
		if item.device.Disabled {
			disabled = append(disabled, item.name)
		} else {
			active = append(active, item)
		}
	}

	return active, disabled, nil
}

// matchingMembers lists the devices asked for, in that order, or every one the caller may read, by name, keeping
// those of the type and tags asked for. A device the caller may not read is reported as unknown, as the MCP
// server hides it.
func matchingMembers(req *action.Request) ([]member, error) {
	kind := config.Kind(req.Args.String(paramType))
	if kind != "" && !slices.Contains(config.Kinds(), kind) {
		return nil, fmt.Errorf("%w: type %q is not one of %v", action.ErrArguments, kind, config.Kinds())
	}

	names := req.Args.Lines(paramDevices)
	explicit := len(names) > 0

	if !explicit {
		names = req.Config.Names()
	}

	members := make([]member, 0, len(names))

	for _, name := range names {
		device, err := req.Config.Device(name)
		if err != nil || !req.Reads(device) {
			if !explicit {
				continue
			}

			return nil, fmt.Errorf("%w: no device called %q is available", action.ErrArguments, name)
		}

		if (kind == "" || device.Type == kind) && device.Tagged(req.Args.Lines(paramTag)) {
			members = append(members, member{device: device, name: name})
		}
	}

	if len(members) == 0 {
		return nil, fmt.Errorf("%w: no device is available of the type and tags asked for", action.ErrArguments)
	}

	return members, nil
}

func (f *functions) summarize(
	ctx context.Context, req *action.Request, item member, options *snmpclient.Options,
) summary {
	if item.device.Type == config.KindPhone {
		return f.summarizePhone(ctx, req, item)
	}

	host, port := item.device.HostPort("")
	result := summary{
		state: "", family: "-", uptime: "-", detail: "", portsDown: 0, alarm: false, down: false, unread: false,
	}

	var client snmpclient.Agent

	if options.Community != "" {
		client = f.connect(host, options)

		variables, err := client.Get(ctx, sysUpTime)
		if err == nil {
			result.state = "up"
			result.uptime = uptime(variables)
		}
	}

	if result.state == "" {
		client = nil
		result.state = f.reachWeb(ctx, host, port)
		result.down = result.state == "DOWN"
	}

	if result.down {
		result.family = cmp.Or(item.device.Family, noValue)

		return result
	}

	family, err := req.FamilyOf(ctx, item.name, item.device)
	if err == nil && family != "" {
		result.family = family
	}

	if client == nil {
		return result
	}

	switch item.device.Type {
	case config.KindSwitch:
		result.detail, result.portsDown, result.unread = ports(ctx, client)
	case config.KindUPS:
		result.detail, result.alarm, result.unread = upsAlarm(ctx, client)
	case config.KindBMC, config.KindRadio, config.KindCamera, config.KindPrinter, config.KindNAS,
		config.KindPhone, config.KindUniFi, config.KindNetwork:
	}

	return result
}

// summarizePhone asks a phone by SIP OPTIONS instead of SNMP, which phones seldom run: the answer names its
// model and firmware. A phone whose SIP does not answer cannot ring, so it is down whatever its web does.
func (f *functions) summarizePhone(ctx context.Context, req *action.Request, item member) summary {
	host, port := item.device.HostPort("")
	result := summary{
		state: "up (sip)", family: cmp.Or(item.device.Family, noValue), uptime: "-", detail: "", portsDown: 0,
		alarm: false, down: false, unread: false,
	}

	answer, err := f.sip(ctx, host, sipclient.PortOr(item.device.SIP.Port), item.device.SIP.User)
	if err != nil {
		result.state, result.down = "DOWN (no SIP)", true

		if open := f.webPort(ctx, host, port); open != "" {
			result.state = "DOWN (no SIP, tcp/" + open + " open)"
		}

		return result
	}

	result.detail = answer.Agent()

	family, err := req.FamilyOf(ctx, item.name, item.device)
	if err == nil && family != "" {
		result.family = family
	}

	return result
}

// reachWeb probes the web port of a device that does not answer SNMP.
func (f *functions) reachWeb(ctx context.Context, host, port string) string {
	if open := f.webPort(ctx, host, port); open != "" {
		return "up (tcp/" + open + ", no SNMP)"
	}

	return "DOWN"
}

// webPort returns the web port that accepts a TCP connection, the one in the address or else 443 or 80;
// empty when none does. It never probes the console port, whose connections without a login some switches
// count as failed logins.
func (f *functions) webPort(ctx context.Context, host, port string) string {
	candidates := []string{"443", "80"}
	if port != "" {
		candidates = []string{port}
	}

	for _, candidate := range candidates {
		if f.probe(ctx, host, candidate) {
			return candidate
		}
	}

	return ""
}

func uptime(variables []snmpclient.Variable) string {
	for _, variable := range variables {
		ticks, err := strconv.ParseInt(variable.Value, 10, 64)
		if err == nil && variable.Type == snmpclient.TagTimeTicks {
			return compact(time.Duration(ticks/ticksPerSec) * time.Second)
		}
	}

	return "-"
}

// compact shows a duration in its two largest units, as 41d3h, 5h12m or 7m.
func compact(value time.Duration) string {
	const day = 24 * time.Hour

	days, hours, minutes := value/day, value%day/time.Hour, value%time.Hour/time.Minute

	switch {
	case days > 0:
		return fmt.Sprintf("%dd%dh", days, hours)
	case hours > 0:
		return fmt.Sprintf("%dh%dm", hours, minutes)
	default:
		return fmt.Sprintf("%dm", minutes)
	}
}

// ports counts the Ethernet ports up and names those with a description that are down while enabled:
// a port someone labelled is one that should carry something. It also returns how many those are, and whether the
// agent did not tell the state of the ports.
func ports(ctx context.Context, client snmpclient.Agent) (string, int, bool) {
	types, typeErr := column(ctx, client, ifType)
	admin, adminErr := column(ctx, client, ifAdminStatus)
	oper, operErr := column(ctx, client, ifOperStatus)

	err := firstError(typeErr, adminErr, operErr)
	if err != nil {
		return "ports not read: " + err.Error(), 0, true
	}

	if len(types) == 0 || len(admin) == 0 || len(oper) == 0 {
		return "ports not read: the agent gives no state of them", 0, true
	}

	return summarizePorts(ctx, client, types, admin, oper)
}

func summarizePorts(
	ctx context.Context, client snmpclient.Agent, types, admin, oper map[string]string,
) (string, int, bool) {
	var ethernet, running, incomplete int

	var down []int

	for index, kind := range types {
		number, convErr := strconv.Atoi(index)
		if convErr != nil || !snmpports.IsEthernet(kind) {
			continue
		}

		ethernet++

		linkUp := oper[index] == statusUp
		if linkUp {
			running++
		}

		if !snmpports.KnownPortState(admin[index], oper[index]) {
			incomplete++
		} else if !linkUp && admin[index] == statusUp {
			down = append(down, number)
		}
	}

	if ethernet == 0 {
		return "ports: no Ethernet ports", 0, false
	}

	text := fmt.Sprintf("ports %d/%d up", running, ethernet)

	labelled, unread := described(ctx, client, down)
	text += formatDownPorts(labelled, unread)

	if incomplete > 0 {
		text += fmt.Sprintf("; incomplete port states: %d", incomplete)
	}

	return text, len(labelled) + unread, incomplete > 0
}

func formatDownPorts(labelled []string, unread int) string {
	var text string

	if len(labelled) > 0 {
		text += "; down: " + strings.Join(labelled[:min(len(labelled), downShown)], ", ")
		if len(labelled) > downShown {
			text += fmt.Sprintf(" and %d more", len(labelled)-downShown)
		}
	}

	if unread > 0 {
		text += fmt.Sprintf("; the descriptions of %d more ports down were not read", unread)
	}

	return text
}

// column walks one column of a table into values by index.
func column(ctx context.Context, client snmpclient.Agent, root string) (map[string]string, error) {
	values := map[string]string{}

	err := client.Walk(ctx, root, false, func(variable snmpclient.Variable) error {
		values[strings.TrimPrefix(variable.OID, strings.TrimPrefix(root, ".")+".")] = variable.Value

		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("walk %s: %w", root, err)
	}

	return values, nil
}

// described returns the down ports that have a description, as "name (description)", in index order, and how many
// ports the agent did not tell of.
func described(ctx context.Context, client snmpclient.Agent, numbers []int) ([]string, int) {
	slices.Sort(numbers)

	var (
		labelled []string
		unread   int
	)

	for chunk := range slices.Chunk(numbers, getChunk/2) { //nolint:mnd // Two OIDs per port.
		oids := make([]string, 0, getChunk)
		for _, number := range chunk {
			oids = append(oids, ifName+"."+strconv.Itoa(number), ifAlias+"."+strconv.Itoa(number))
		}

		variables, err := client.Get(ctx, oids...)
		if err != nil {
			unread += len(chunk)

			continue
		}

		values := map[string]string{}
		for _, variable := range variables {
			// Text and not Display: a description with an accent comes in hexadecimal.
			values["."+variable.OID] = strings.TrimSpace(variable.Text())
		}

		for _, number := range chunk {
			index := strconv.Itoa(number)

			alias := values[ifAlias+"."+index]
			if alias == "" {
				continue
			}

			name := values[ifName+"."+index]
			if name == "" {
				name = "if" + index
			}

			labelled = append(labelled, fmt.Sprintf("%s (%s)", name, alias))
		}
	}

	return labelled, unread
}

// upsAlarm reads the alarms of a UPS card: PowerNet-MIB on APC cards, UPS-MIB on the rest and on APC cards
// that offer it too. It also returns whether there is one, and whether the card did not tell all of them.
func upsAlarm(ctx context.Context, client snmpclient.Agent) (string, bool, bool) {
	var problems, notes []string

	answered := false

	variables, err := client.Get(ctx, apcBattery, apcReplace, apcOutput)
	if err == nil && len(variables) > 0 {
		answered = true
		problems, notes = apcAlarms(variables)
	}

	present, presentErr := client.Get(ctx, upsAlarmsPresent)
	if presentErr == nil && len(present) > 0 {
		answered = true

		if present[0].Value != "0" {
			problems = append(problems, standardAlarms(ctx, client, present[0].Value)...)
		}
	}

	problems = compactList(problems)
	// An agent that refuses an object does not have it.
	unread := err != nil && !errors.Is(err, snmpclient.ErrAgent) ||
		presentErr != nil && !errors.Is(presentErr, snmpclient.ErrAgent)

	switch {
	case len(problems) > 0:
		return "UPS ALARM: " + strings.Join(append(problems, notes...), "; "), true, unread
	case unread:
		return "UPS alarms not read: " + firstError(err, presentErr).Error(), false, true
	case !answered:
		return "UPS: no PowerNet-MIB or UPS-MIB alarm data", false, true
	case len(notes) > 0:
		return "UPS ok: " + strings.Join(notes, "; "), false, false
	default:
		return "UPS ok", false, false
	}
}

func apcAlarms(variables []snmpclient.Variable) ([]string, []string) {
	var problems, notes []string

	for _, variable := range variables {
		switch "." + variable.OID {
		case apcBattery:
			switch variable.Value {
			case "2":
			case "3":
				problems = append(problems, "low battery")
			case "4":
				problems = append(problems, "battery in fault")
			case "5":
				problems = append(problems, "no battery")
			default:
				notes = append(notes, "battery status unknown")
			}
		case apcReplace:
			if variable.Value == "2" {
				problems = append(problems, "battery needs replacing")
			}
		case apcOutput:
			name := ups.Outputs()[variable.Value]
			if name == "" {
				name = "output status " + variable.Value
			}

			switch {
			case variable.Value == "2":
			case slices.Contains(ups.Mains(), variable.Value):
				notes = append(notes, name)
			default:
				problems = append(problems, name)
			}
		}
	}

	return problems, notes
}

// standardAlarms names the alarms of the UPS-MIB alarm table, or tells how many there are when the table
// does not answer.
func standardAlarms(ctx context.Context, client snmpclient.Agent, count string) []string {
	var names []string

	err := client.Walk(ctx, upsAlarmDescr, false, func(variable snmpclient.Variable) error {
		number, convErr := strconv.Atoi(strings.TrimPrefix(variable.Value, upsWellKnown))
		if convErr == nil && number >= 1 && number <= len(upsAlarms()) {
			names = append(names, upsAlarms()[number-1])
		} else {
			names = append(names, "alarm "+variable.Value)
		}

		return nil
	})
	if err != nil || len(names) == 0 {
		return []string{count + " UPS-MIB alarms"}
	}

	return names
}

// compactList drops repeated problems, as both MIBs report a battery on its own.
func compactList(items []string) []string {
	var unique []string

	for _, item := range items {
		if !slices.Contains(unique, item) {
			unique = append(unique, item)
		}
	}

	return unique
}

// fleetDevice is one device of the JSON summary.
type fleetDevice struct {
	Name      string `json:"name"`
	Type      string `json:"type"`
	Family    string `json:"family"`
	State     string `json:"state"`
	Uptime    string `json:"uptime"`
	Detail    string `json:"detail"`
	PortsDown int    `json:"ports_down"`
	Down      bool   `json:"down"`
	Alarm     bool   `json:"alarm"`
	Unread    bool   `json:"unread"`
}

// fleetReport is the JSON summary of the fleet.
type fleetReport struct {
	Notes     []string      `json:"notes"`
	Devices   []fleetDevice `json:"devices"`
	Answer    int           `json:"answer"`
	Down      int           `json:"down"`
	Alarms    int           `json:"ups_alarms"`
	PortsDown int           `json:"ports_down"`
	Unread    int           `json:"unread"`
}

func printFleet(req *action.Request, notes *noter, members []member, summaries []summary) error {
	report := fleetReport{
		Notes: notes.notes, Devices: make([]fleetDevice, 0, len(members)), Answer: 0, Down: 0, Alarms: 0,
		PortsDown: 0, Unread: 0,
	}
	rows := make([][]string, 0, len(members))

	for index, item := range members {
		result := summaries[index]

		if result.down {
			report.Down++
		} else if !result.unread || item.device.Type != config.KindUniFi {
			report.Answer++
		}

		if result.alarm {
			report.Alarms++
		}

		if result.unread {
			report.Unread++
		}

		report.PortsDown += result.portsDown
		report.Devices = append(report.Devices, fleetDevice{
			Name: item.name, Type: string(item.device.Type), Family: result.family, State: result.state,
			Uptime: result.uptime, Detail: result.detail, PortsDown: result.portsDown, Down: result.down,
			Alarm: result.alarm, Unread: result.unread,
		})
		rows = append(rows, []string{
			item.name, string(item.device.Type), result.family, result.state, result.uptime, result.detail,
		})
	}

	err := printReport(req, report, rows)
	if err != nil {
		return err
	}

	if !req.Args.Bool(paramJSON) {
		req.Printf("%d devices: %d answer, %d down, %d UPS alarms", len(members), report.Answer, report.Down,
			report.Alarms)
	}

	return findings(req, report.Down+report.Alarms+report.PortsDown+report.Unread, fmt.Sprintf(
		"problems: %d devices down, %d UPS alarms, %d described ports down, %d devices not read whole", report.Down,
		report.Alarms, report.PortsDown, report.Unread,
	))
}

// printReport writes report as JSON, or rows as a table.
func printReport(req *action.Request, report any, rows [][]string) error {
	if req.Args.Bool(paramJSON) {
		return uniform.PrintJSON(req, report)
	}

	return uniform.PrintTable(req, rows)
}
