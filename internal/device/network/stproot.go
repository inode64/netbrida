package network

import (
	"cmp"
	"encoding/binary"
	"fmt"
	"maps"
	"net"
	"slices"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/config"
)

// The root of the spanning tree a switch knows, by BRIDGE-MIB: dot1dStpDesignatedRoot, the bridge ID of the
// root, two bytes of priority and the MAC address of the bridge; and dot1dBaseBridgeAddress, the MAC address
// of the switch in its own bridge ID.
const (
	stpDesignatedRoot = ".1.3.6.1.2.1.17.2.5.0"
	baseBridgeAddress = ".1.3.6.1.2.1.17.1.1.0"
	bridgeIDLength    = 8
	priorityLength    = 2
	// kindSTPRoot is a spanning tree whose root is not global.lan.stp_root.
	kindSTPRoot = "stp-root"
)

// bridgeID is the root bridge a switch reports.
type bridgeID struct {
	mac      string
	priority uint16
}

// rootOf reads the root bridge of the spanning tree the switch knows, when STP runs on a port of it that is up:
// with STP off a switch reports itself as root.
func (s *loopSwitch) rootOf() (bridgeID, bool) {
	none := bridgeID{mac: "", priority: 0}

	runs := slices.ContainsFunc(slices.Collect(maps.Keys(s.stp)), func(port int) bool {
		return s.up[s.found.interfaces[port]] && !s.stpOff(port)
	})
	if s.found.err != nil || !runs {
		return none, false
	}

	data, isOctets := octetsOf(s.second.values[stpDesignatedRoot])
	if !isOctets || len(data) != bridgeIDLength {
		return none, false
	}

	mac, isMAC := macText(data[priorityLength:])

	return bridgeID{mac: mac, priority: binary.BigEndian.Uint16(data)}, isMAC
}

// rootFindings tells the spanning tree roots the switches report: a note each, and an alert for each that is
// not global.lan.stp_root, a switch of the configuration or the MAC address of its bridge. A host that sends
// bridge IDs better than the root's takes the root over, and the traffic between the switches through it.
func rootFindings(read []loopSwitch, lan *config.LAN, notes *noter, now time.Time) []finding {
	roots := map[bridgeID][]string{}

	for index := range read {
		if root, known := read[index].rootOf(); known {
			roots[root] = append(roots[root], read[index].name)
		}
	}

	ordered := slices.SortedFunc(maps.Keys(roots), func(left, right bridgeID) int {
		return cmp.Or(cmp.Compare(left.priority, right.priority), strings.Compare(left.mac, right.mac))
	})

	for _, root := range ordered {
		notes.notef("spanning tree root %s, priority %d: %s", root.mac, root.priority, strings.Join(roots[root], ", "))
	}

	expected, known := expectedRoot(read, lan.STPRoot)

	switch {
	case lan.STPRoot == "":
		return nil
	case !known:
		notes.notef("global.lan.stp_root %s was not read: the root of the spanning tree is not checked", lan.STPRoot)

		return nil
	}

	found := []finding{}

	for _, root := range ordered {
		if root.mac != expected {
			found = append(found, finding{
				At: now, Severity: severityAlert, Kind: kindSTPRoot, IP: "", MAC: root.mac, Previous: expected,
				Interface: "", Where: strings.Join(roots[root], ", "),
				Detail: fmt.Sprintf("root bridge with priority %d, not %s (global.lan.stp_root)", root.priority,
					lan.STPRoot),
			})
		}
	}

	return found
}

// expectedRoot is the MAC address of the bridge of global.lan.stp_root: the switch of that name, which must
// have answered, else the MAC address it gives.
func expectedRoot(read []loopSwitch, root string) (string, bool) {
	at := slices.IndexFunc(read, func(item loopSwitch) bool { return item.name == root })
	if at >= 0 {
		return macValue(read[at].second.values[baseBridgeAddress])
	}

	hardware, err := net.ParseMAC(root)
	if err != nil || len(hardware) != macOctets {
		return "", false
	}

	return hardware.String(), true
}
