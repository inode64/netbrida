package network

import (
	"cmp"
	"context"
	"encoding/binary"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/transport/snmpclient"
)

// The root of the spanning tree a switch knows, by BRIDGE-MIB: dot1dStpDesignatedRoot, the bridge ID of the
// root, two bytes of priority and the MAC address of the bridge; and dot1dBaseBridgeAddress, the MAC address
// of the switch in its own bridge ID.
const (
	stpDesignatedRoot = ".1.3.6.1.2.1.17.2.5.0"
	baseBridgeAddress = ".1.3.6.1.2.1.17.1.1.0"
	// mstpDesignatedRoot is ieee8021MstpDesignatedRoot (IEEE8021-MSTP-MIB), the root of each MSTP instance,
	// indexed by the bridge component and the instance; instance 0 is the common spanning tree.
	mstpDesignatedRoot = ".1.3.111.2.802.1.1.6.1.2.1.7"
	bridgeIDLength     = 8
	priorityLength     = 2
	// kindSTPRoot is a spanning tree whose root is not global.lan.stp_root.
	kindSTPRoot = "stp-root"
)

// bridgeID is the root bridge a switch reports.
type bridgeID struct {
	mac      string
	priority uint16
}

// instanceRoot is the root bridge a switch reports for an MSTP instance.
type instanceRoot struct {
	root     bridgeID
	instance int
}

// runsSTP tells whether STP runs on a port of the switch that is up: with STP off a switch reports itself, or
// anything, as root.
func (s *loopSwitch) runsSTP() bool {
	return s.found.err == nil && slices.ContainsFunc(slices.Collect(maps.Keys(s.stp)), func(port int) bool {
		return s.up[s.found.interfaces[port]] && !s.stpOff(port)
	})
}

// rootOf reads the root bridge of the spanning tree the switch knows, when STP runs on it.
func (s *loopSwitch) rootOf() (bridgeID, bool) {
	if !s.runsSTP() {
		return bridgeID{mac: "", priority: 0}, false
	}

	return parseBridgeID(s.second.values[stpDesignatedRoot])
}

// parseBridgeID reads a bridge ID: two bytes of priority and the MAC address of the bridge.
func parseBridgeID(variable snmpclient.Variable) (bridgeID, bool) {
	data, isOctets := octetsOf(variable)
	if !isOctets || len(data) != bridgeIDLength {
		return bridgeID{mac: "", priority: 0}, false
	}

	mac, isMAC := macText(data[priorityLength:])

	return bridgeID{mac: mac, priority: binary.BigEndian.Uint16(data)}, isMAC
}

// mstpRoots reads the root of each MSTP instance but the common spanning tree, which dot1dStpDesignatedRoot
// gives; false when the switch gives no IEEE8021-MSTP-MIB.
func mstpRoots(ctx context.Context, client snmpclient.Agent) (map[int]bridgeID, bool, error) {
	roots, given := map[int]bridgeID{}, false

	err := snmpclient.Unordered(client).Walk(ctx, mstpDesignatedRoot, false, func(variable snmpclient.Variable) error {
		given = true
		index := strings.TrimPrefix(variable.OID, strings.TrimPrefix(mstpDesignatedRoot, ".")+".")
		_, instance, indexed := strings.Cut(index, ".")
		number, err := strconv.Atoi(instance)

		if root, isRoot := parseBridgeID(variable); indexed && err == nil && number > 0 && isRoot {
			roots[number] = root
		}

		return nil
	})
	if err != nil {
		return roots, given, fmt.Errorf("MSTP roots: %w", err)
	}

	return roots, given, nil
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

	if lan.STPRoot == "" {
		return nil
	}

	expected, known := expectedRoot(read, lan.STPRoot)
	if !known {
		notes.notef("global.lan.stp_root %s was not read: the root of the spanning tree is not checked",
			shownRoot(notes.req, lan.STPRoot))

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

// instanceRootFindings tells the roots of the MSTP instances the switches report, as rootFindings does for the
// common spanning tree: a note each, and an alert for each that is not the root global.lan.stp_instance_roots
// names for the instance, or else stp_root. The switches on which STP runs that give no IEEE8021-MSTP-MIB are
// noted: their instances, or VLANs with a spanning tree each, may have other roots, which are not read.
func instanceRootFindings(read []loopSwitch, lan *config.LAN, notes *noter, now time.Time) []finding {
	roots := map[instanceRoot][]string{}

	var without []string

	for index := range read {
		item := &read[index]

		switch {
		case !item.runsSTP():
		case !item.mstp && item.missing != nil:
		case !item.mstp:
			without = append(without, item.name)
		default:
			for instance, root := range item.instances {
				key := instanceRoot{root: root, instance: instance}
				roots[key] = append(roots[key], item.name)
			}
		}
	}

	if len(without) > 0 {
		notes.notef("%s: no IEEE8021-MSTP-MIB, so only the root of the common spanning tree is read, not those of "+
			"MSTP instances or of each VLAN", strings.Join(without, ", "))
	}

	found := []finding{}

	for _, key := range slices.SortedFunc(maps.Keys(roots), func(left, right instanceRoot) int {
		return cmp.Or(cmp.Compare(left.instance, right.instance), cmp.Compare(left.root.priority, right.root.priority),
			strings.Compare(left.root.mac, right.root.mac))
	}) {
		where := strings.Join(roots[key], ", ")
		notes.notef("spanning tree root of MSTP instance %d %s, priority %d: %s", key.instance, key.root.mac,
			key.root.priority, where)

		if item, isRogue := rogueInstanceRoot(read, lan, key, notes); isRogue {
			item.At, item.Where = now, where
			found = append(found, item)
		}
	}

	return found
}

// rogueInstanceRoot is the alert of the root of an instance that is not the one the configuration names.
func rogueInstanceRoot(read []loopSwitch, lan *config.LAN, key instanceRoot, notes *noter) (finding, bool) {
	name, setting := lan.STPInstanceRoots[key.instance], fmt.Sprintf("stp_instance_roots %d", key.instance)
	if name == "" {
		name, setting = lan.STPRoot, "stp_root"
	}

	expected, known := expectedRoot(read, name)
	if name != "" && !known {
		notes.notef("global.lan.%s %s was not read: the root of MSTP instance %d is not checked", setting,
			shownRoot(notes.req, name), key.instance)
	}

	return finding{
		At: time.Time{}, Severity: severityAlert, Kind: kindSTPRoot, IP: "", MAC: key.root.mac, Previous: expected,
		Interface: "", Where: "",
		Detail: fmt.Sprintf("root bridge of MSTP instance %d with priority %d, not %s (global.lan.%s)",
			key.instance, key.root.priority, name, setting),
	}, name != "" && known && key.root.mac != expected
}

// shownRoot is how a note names a root that was not read, which may be a switch the caller may not read.
func shownRoot(req *action.Request, root string) string {
	device, err := req.Config.Device(root)
	if err == nil && !req.Reads(device) {
		return "(a switch you may not read)"
	}

	return root
}

// expectedRoot is the MAC address of the bridge of global.lan.stp_root: the switch of that name, which must
// have answered, else the MAC address it gives.
func expectedRoot(read []loopSwitch, root string) (string, bool) {
	at := slices.IndexFunc(read, func(item loopSwitch) bool { return item.name == root })
	if at >= 0 {
		return macValue(read[at].second.values[baseBridgeAddress])
	}

	return config.EthernetMAC(root)
}
