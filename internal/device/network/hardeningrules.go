package network

import (
	"net"
	"net/netip"
	"regexp"
	"strings"

	"github.com/inode64/netbrida/internal/device/switches"
)

// The protections hardening-audit looks for, as the checks parameter names them.
const (
	checkDHCPSnooping  = "dhcp-snooping"
	checkARPInspection = "arp-inspection"
	checkBPDUGuard     = "bpdu-guard"
	checkStormControl  = "storm-control"
	checkManagement    = "management"
)

// languageTPLink is the configuration language the two TP-Link families share; the others are named as their
// family.
const languageTPLink = "tplink"

func hardeningChecks() []string {
	return []string{checkDHCPSnooping, checkARPInspection, checkBPDUGuard, checkStormControl, checkManagement}
}

// The lines of each configuration language, matched without the spaces around them. A line that turns a
// protection off starts with "no" or says disable, which none of these takes.
var (
	tplinkPort = regexp.MustCompile(
		`^interface (?:fastEthernet|gigabitEthernet|two-gigabitEthernet|ten-gigabitEthernet) \d`,
	)
	tplinkDHCP       = regexp.MustCompile(`^ip dhcp (?:snooping|filter)$`)
	tplinkDHCPPort   = regexp.MustCompile(`^ip dhcp filter$`)
	tplinkBPDU       = regexp.MustCompile(`^spanning-tree bpduguard$`)
	tplinkManagement = regexp.MustCompile(`^user access-control (?:ip|mac|port)-based `)
	tplinkAllowed    = regexp.MustCompile(`^user access-control ip-based (\d+\.\d+\.\d+\.\d+) (\d+\.\d+\.\d+\.\d+)`)

	dgs1510Port     = regexp.MustCompile(`^interface ethernet \d`)
	dgs1510DHCP     = regexp.MustCompile(`^ip dhcp snooping(?: vlan .+)?$`)
	dgs1510DHCPPort = regexp.MustCompile(`^ip dhcp (?:snooping )?server-screen\b`)
	dgs1510BPDU     = regexp.MustCompile(`^spanning-tree bpdu-protection\b`)

	// A DGS-2000 has no port blocks: every line names its ports, and says enable or disable.
	dgs2000Line = regexp.MustCompile(`^config ports \S+ `)
	dgs2000DHCP = regexp.MustCompile(`^config filter dhcp_server (?:ports )?\S+ .*\bstate enable\b`)
	dgs2000ARP  = regexp.MustCompile(
		`^config address_binding ip_mac ports \S+ .*\barp_inspection (?:strict|loose)\b`,
	)
	dgs2000BPDU       = regexp.MustCompile(`^config bpdu_protection ports \S+ .*\bstate enable\b`)
	dgs2000Storm      = regexp.MustCompile(`^config traffic control \S+ .*\b(?:broadcast|multicast|unicast) enable\b`)
	dgs2000Management = regexp.MustCompile(`^enable trusted_host\b`)
	dgs2000Allowed    = regexp.MustCompile(`^create trusted_host (?:network )?(\d+\.\d+\.\d+\.\d+(?:/\d+)?)`)

	s3900Port     = regexp.MustCompile(`^interface (?:Fast|Giga|TGiga)Ethernet\d`)
	s3900DHCP     = regexp.MustCompile(`^ip dhcp-relay snooping$`)
	s3900BPDU     = regexp.MustCompile(`^spanning-tree portfast bpduguard\b`)
	s3900BPDUPort = regexp.MustCompile(`^spanning-tree bpduguard(?: enable)?$`)

	ies3110Port = regexp.MustCompile(
		`^interface (?:Fast|Gigabit|2\.5Gigabit|5Gigabit|10Gigabit)Ethernet \d+/\d+$`,
	)
	ies3110DHCP       = regexp.MustCompile(`^ip dhcp snooping$`)
	ies3110BPDU       = regexp.MustCompile(`^spanning-tree edge bpdu-guard\b`)
	ies3110BPDUPort   = regexp.MustCompile(`^spanning-tree bpdu-guard\b`)
	ies3110Storm      = regexp.MustCompile(`^qos storm `)
	ies3110Management = regexp.MustCompile(`^access management$`)
	ies3110Allowed    = regexp.MustCompile(`^access management \d+ \d+ ([0-9a-fA-F.:]+)(?: to ([0-9a-fA-F.:]+))?`)

	// Lines several languages share.
	arpInspection     = regexp.MustCompile(`^ip arp inspection(?: vlan .+)?$`)
	arpInspectionVLAN = regexp.MustCompile(`^ip arp inspection vlan `)
	// A storm control names the frames it limits; its other lines, such as action or rate-mode, only say how.
	stormControl = regexp.MustCompile(`^storm-control (?:broadcast|multicast|(?:\S+-)?unicast|dlf)\b`)
	accessClass  = regexp.MustCompile(`^(?:ip https? )?access-class \S`)
)

// protectionRule tells the lines that turn a protection on: switch for the whole switch, port for the port
// of the block the line is in.
type protectionRule struct {
	onSwitch, onPort *regexp.Regexp
}

// configLanguage is how some switch families write their configuration.
type configLanguage struct {
	// port matches the line that starts the block of a port; own, a line no other language writes.
	port, own *regexp.Regexp
	// allowed takes, out of a line, an address the switch lets manage it and its mask or the last address
	// of its range; nil where the configuration names an access list instead.
	allowed *regexp.Regexp
	rules   map[string]protectionRule
	name    string
}

func configLanguages() []configLanguage {
	return []configLanguage{
		{
			port: tplinkPort, own: tplinkPort, allowed: tplinkAllowed, name: languageTPLink,
			rules: map[string]protectionRule{
				checkDHCPSnooping:  {onSwitch: tplinkDHCP, onPort: tplinkDHCPPort},
				checkARPInspection: {onSwitch: arpInspection, onPort: nil},
				checkBPDUGuard:     {onSwitch: nil, onPort: tplinkBPDU},
				checkStormControl:  {onSwitch: nil, onPort: stormControl},
				checkManagement:    {onSwitch: tplinkManagement, onPort: nil},
			},
		},
		{
			port: dgs1510Port, own: dgs1510Port, allowed: nil, name: switches.DGS1510,
			rules: map[string]protectionRule{
				checkDHCPSnooping:  {onSwitch: dgs1510DHCP, onPort: dgs1510DHCPPort},
				checkARPInspection: {onSwitch: arpInspectionVLAN, onPort: nil},
				checkBPDUGuard:     {onSwitch: nil, onPort: dgs1510BPDU},
				checkStormControl:  {onSwitch: nil, onPort: stormControl},
				checkManagement:    {onSwitch: accessClass, onPort: nil},
			},
		},
		{
			port: nil, own: dgs2000Line, allowed: dgs2000Allowed, name: switches.DGS2000,
			rules: map[string]protectionRule{
				checkDHCPSnooping:  {onSwitch: dgs2000DHCP, onPort: nil},
				checkARPInspection: {onSwitch: dgs2000ARP, onPort: nil},
				checkBPDUGuard:     {onSwitch: dgs2000BPDU, onPort: nil},
				checkStormControl:  {onSwitch: dgs2000Storm, onPort: nil},
				checkManagement:    {onSwitch: dgs2000Management, onPort: nil},
			},
		},
		{
			port: s3900Port, own: s3900Port, allowed: nil, name: switches.FSS3900,
			rules: map[string]protectionRule{
				checkDHCPSnooping:  {onSwitch: s3900DHCP, onPort: nil},
				checkARPInspection: {onSwitch: arpInspectionVLAN, onPort: nil},
				checkBPDUGuard:     {onSwitch: s3900BPDU, onPort: s3900BPDUPort},
				checkStormControl:  {onSwitch: nil, onPort: stormControl},
				checkManagement:    {onSwitch: accessClass, onPort: nil},
			},
		},
		{
			port: ies3110Port, own: ies3110Port, allowed: ies3110Allowed, name: switches.FSIES3110,
			rules: map[string]protectionRule{
				checkDHCPSnooping:  {onSwitch: ies3110DHCP, onPort: nil},
				checkARPInspection: {onSwitch: arpInspection, onPort: nil},
				checkBPDUGuard:     {onSwitch: ies3110BPDU, onPort: ies3110BPDUPort},
				checkStormControl:  {onSwitch: ies3110Storm, onPort: ies3110Storm},
				checkManagement:    {onSwitch: ies3110Management, onPort: nil},
			},
		},
	}
}

// posture is what a configuration tells of the protections of its switch.
type posture struct {
	// onSwitch tells the protections on for the whole switch, onPorts on how many ports each of the others
	// is on.
	onSwitch map[string]bool
	onPorts  map[string]int
	language string
	// allowed are the addresses, prefixes and ranges the switch lets manage it.
	allowed []string
	ports   int
}

// on tells whether the configuration turns the protection on, on the switch or on some port.
func (p *posture) on(check string) bool { return p.onSwitch[check] || p.onPorts[check] > 0 }

// readPosture reads the protections out of a configuration, and tells whether it is in a language it knows.
func readPosture(text string) (*posture, bool) {
	lines := strings.Split(text, "\n")

	language, known := languageOf(lines)
	if !known {
		return nil, false
	}

	found := &posture{
		onSwitch: map[string]bool{}, onPorts: map[string]int{}, language: language.name, allowed: nil, ports: 0,
	}
	counted := map[string]int{}
	// A block of another interface, such as a port channel or a VLAN, is of no port nor of the whole switch.
	inPort, inOther := false, false

	for _, raw := range lines {
		line := strings.TrimSpace(raw)

		switch {
		// TP-Link leaves lines of spaces inside its blocks.
		case line == "":
		case language.port != nil && language.port.MatchString(line):
			found.ports++
			inPort, inOther = true, false
		case strings.HasPrefix(line, "interface "):
			inPort, inOther = false, true
		case inOther && indented(raw):
		default:
			inPort, inOther = inPort && indented(raw), false

			found.allowed = append(found.allowed, allowedBy(&language, line)...)
			found.apply(language.rules, line, inPort, counted)
		}
	}

	return found, true
}

// indented tells whether a line belongs to the block above it.
func indented(raw string) bool { return raw[0] == ' ' || raw[0] == '\t' }

// apply takes what a line turns on: for its port inside a port block, for the switch outside. counted is the
// last port each protection was counted on, as several lines of one port count once.
func (p *posture) apply(rules map[string]protectionRule, line string, inPort bool, counted map[string]int) {
	for check, rule := range rules {
		switch {
		case inPort && rule.onPort != nil && rule.onPort.MatchString(line) && counted[check] != p.ports:
			counted[check] = p.ports
			p.onPorts[check]++
		case !inPort && rule.onSwitch != nil && rule.onSwitch.MatchString(line):
			p.onSwitch[check] = true
		}
	}
}

// languageOf is the language whose own line the configuration holds.
func languageOf(lines []string) (configLanguage, bool) {
	languages := configLanguages()

	for _, raw := range lines {
		line := strings.TrimSpace(raw)

		for index := range languages {
			if languages[index].own.MatchString(line) {
				return languages[index], true
			}
		}
	}

	return configLanguage{port: nil, own: nil, allowed: nil, rules: nil, name: ""}, false
}

// allowedBy is what a line lets manage the switch: an address, a prefix or a range of addresses.
func allowedBy(language *configLanguage, line string) []string {
	if language.allowed == nil {
		return nil
	}

	match := language.allowed.FindStringSubmatch(line)
	if match == nil {
		return nil
	}

	// The last group is the mask or the last address, where the language writes one.
	first, second := match[1], strings.Join(match[2:], "")

	prefix, err := netip.ParsePrefix(first)
	if err == nil {
		return []string{prefixText(prefix)}
	}

	addr, err := netip.ParseAddr(first)

	switch {
	case err != nil:
		return nil
	case second == "" || second == first:
		return []string{addr.String()}
	}

	// 255.255.255.255 is also the last address of a range, so only the line tells them apart.
	ones, bits := net.IPMask(net.ParseIP(second).To4()).Size()
	if bits != 0 && !strings.Contains(match[0], " to ") {
		return []string{prefixText(netip.PrefixFrom(addr, ones))}
	}

	return []string{first + "-" + second}
}

// prefixText writes a prefix that holds one address as that address.
func prefixText(prefix netip.Prefix) string {
	if prefix.IsSingleIP() {
		return prefix.Addr().String()
	}

	return prefix.Masked().String()
}
