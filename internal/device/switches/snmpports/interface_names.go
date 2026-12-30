package snmpports

import (
	"regexp"
	"strings"

	"github.com/inode64/netbrida/internal/device/uniform"
)

var (
	oldPortName  = regexp.MustCompile(`(?i)^port\s+(\d+):\s+.*\b(copper|fiber)$`)
	slotPortName = regexp.MustCompile(`(?i)^slot0/(\d+)$`)
	// panelName is what an FS IES3110-8TF-R calls by SNMP the port its console calls GigabitEthernet 1/N.
	panelName  = regexp.MustCompile(`(?i)^port\s+(\d+)$`)
	portMedium = regexp.MustCompile(`(?i)(?:^|[ :])(copper|fiber)$`)
)

// mediumMark comes before the medium in the names of some agents, as in "gigabitEthernet 1/0/1 : copper".
const mediumMark = " : "

// interfaceKey normalizes documented name variants, never treating a panel number as an ifIndex.
func interfaceKey(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	if match := oldPortName.FindStringSubmatch(name); match != nil {
		return match[1]
	}

	if match := slotPortName.FindStringSubmatch(name); match != nil {
		return match[1]
	}

	if match := panelName.FindStringSubmatch(name); match != nil {
		return "gi1/" + match[1]
	}

	name, _, _ = strings.Cut(name, mediumMark)

	name = strings.ReplaceAll(name, " ", "")
	for _, prefix := range [][2]string{
		{"tengigabitethernet", "te"},
		{"ten-gigabitethernet", "te"},
		{"gigabitethernet", "gi"},
		{"fastethernet", "fa"},
		{"tgigaethernet", "tg"},
		{"gigaethernet", "g"},
	} {
		if suffix, found := strings.CutPrefix(name, prefix[0]); found {
			return prefix[1] + suffix
		}
	}

	return name
}

func namedMedium(name string) string {
	match := portMedium.FindStringSubmatch(strings.TrimSpace(name))
	if match == nil {
		return ""
	}

	return strings.ToLower(match[1])
}

// matchInterfaces requires a unique match in both directions. In particular a shared SNMP counter cannot
// be assigned to both copper and fiber rows of a combo port whose media the agent does not distinguish.
func matchInterfaces(native []uniform.Port, observed []port) map[int]port {
	byName := map[string][]port{}

	for _, item := range observed {
		if !item.identified {
			continue
		}

		key := interfaceKey(item.name)
		byName[key] = append(byName[key], item)
	}

	matches := map[int]port{}
	used := map[int]int{}

	for index, item := range native {
		key := interfaceKey(item.Name)

		candidates := byName[key]
		if len(candidates) == 0 {
			// Native D-Link combo labels identify a medium, while IF-MIB may name only the physical port.
			key = strings.TrimSuffix(strings.TrimSuffix(key, "(c)"), "(f)")
			candidates = byName[key]
		}

		if len(candidates) == 1 && candidates[0].index > 0 {
			matches[index] = candidates[0]
			used[candidates[0].index]++
		}
	}

	for index, item := range matches {
		if used[item.index] != 1 {
			delete(matches, index)
		}
	}

	return matches
}

// NativePort tells which of the port names a switch lists in its interfaces function is the SNMP interface
// named observed, one of those in interfaces. As the port table, it takes only a match that is unique in both
// directions: a name that fits two ports names none.
func NativePort(native, interfaces []string, observed string) (string, bool) {
	list := make([]uniform.Port, 0, len(native))
	for _, name := range native {
		list = append(list, uniform.Port{Name: name, Status: "", Speed: "", Description: "", Connection: ""})
	}

	seen := make([]port, 0, len(interfaces))
	for index, name := range interfaces {
		seen = append(seen, port{name: name, alias: "", status: "", index: index + 1, identified: true})
	}

	for index, matched := range matchInterfaces(list, seen) {
		if matched.name == observed {
			return native[index], true
		}
	}

	return "", false
}
