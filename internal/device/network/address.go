package network

import (
	"bufio"
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/hostlookup"
	"github.com/inode64/netbrida/internal/transport/snmpclient"
)

// ARP tables of IP-MIB: ipNetToPhysical indexed by ifIndex, address type, length and address, and the older
// ipNetToMedia, IPv4 only, by ifIndex and address.
const (
	ipNetToPhysicalPhysAddress = ".1.3.6.1.2.1.4.35.1.4"
	ipNetToMediaPhysAddress    = ".1.3.6.1.2.1.4.22.1.2"
	ifHighSpeed                = ".1.3.6.1.2.1.31.1.1.1.15"
	// localAdministered is the bit of the first octet of a MAC address set by its owner rather than its
	// maker, as randomized addresses of phones are: no OUI names them.
	localAdministered = 0x02
	// qemuPrefix starts the MAC addresses QEMU and libvirt give to virtual machines, which are locally
	// administered.
	qemuPrefix      = "52:54:00:"
	vendorWidth     = 28
	megabitsPerGiga = 1000
)

// Address types of InetAddressType.
const (
	inetIPv4 = "1"
	inetIPv6 = "2"
)

var (
	// ouiHex and ouiPlain read the OUI files of hwdata and ieee-data, whose prefixes come as 00-00-5E (hex)
	// and again as 00005E (base 16), and of nmap (00005E Name).
	ouiHex   = regexp.MustCompile(`^([0-9A-Fa-f]{2})-([0-9A-Fa-f]{2})-([0-9A-Fa-f]{2})\s+\(hex\)\s+(.+)$`)
	ouiPlain = regexp.MustCompile(`^([0-9A-Fa-f]{6})\s+(?:\(base 16\)\s+)?(.+)$`)
)

// DefaultVendorFiles are the OUI files vendor names come from, the first one present winning: hwdata,
// ieee-data and nmap.
func DefaultVendorFiles() []string {
	return []string{"/usr/share/hwdata/oui.txt", "/usr/share/ieee-data/oui.txt", "/usr/share/nmap/nmap-mac-prefixes"}
}

// ipQuery reads the ip parameter.
func ipQuery(ctx context.Context, req *action.Request, value string) (netip.Addr, error) {
	if value == "" {
		return netip.Addr{}, nil
	}

	addr, err := netip.ParseAddr(value)
	if err != nil {
		target, lookupErr := hostlookup.Lookup(ctx, req.LookupConfig(value), value)
		if lookupErr != nil {
			return netip.Addr{}, fmt.Errorf("%w: %w", action.ErrArguments, lookupErr)
		}

		return target.IP, nil
	}

	return addr.Unmap(), nil
}

// walkNeighborTable leaves partial results with the caller if the agent stops mid-walk. Some agents, such as a
// TP-Link SG2210MP, give the rows out of order, where an ordered walk stops.
func walkNeighborTable(ctx context.Context, client snmpclient.Agent, root string, visit func(index, mac string)) error {
	prefix := strings.TrimPrefix(root, ".") + "."

	return snmpclient.Unordered(client).Walk(ctx, root, false, func(variable snmpclient.Variable) error {
		index, under := strings.CutPrefix(strings.TrimPrefix(variable.OID, "."), prefix)
		if !under {
			return nil
		}

		if mac, valid := macValue(variable); valid {
			visit(index, mac)
		}

		return nil
	})
}

// neighborIndex validates the interface, address type, length and octets of an IP-MIB neighbor index.
func neighborIndex(index string, physical bool) (netip.Addr, string) {
	arcs := strings.Split(index, ".")

	iface, err := strconv.ParseUint(arcs[0], 10, 31)
	if err != nil || iface == 0 {
		return netip.Addr{}, ""
	}

	size, start := net.IPv4len, 1

	if physical {
		const physicalStart = 3
		if len(arcs) < physicalStart || (arcs[1] != inetIPv4 && arcs[1] != inetIPv6) {
			return netip.Addr{}, ""
		}

		start = physicalStart

		if arcs[1] == inetIPv6 {
			size = net.IPv6len
		}

		if arcs[2] != strconv.Itoa(size) {
			return netip.Addr{}, ""
		}
	}

	if len(arcs) != start+size {
		return netip.Addr{}, ""
	}

	octets := make([]byte, size)

	for index, arc := range arcs[start:] {
		octet, parseErr := strconv.ParseUint(arc, 10, 8)
		if parseErr != nil {
			return netip.Addr{}, ""
		}

		octets[index] = byte(octet)
	}

	addr, _ := netip.AddrFromSlice(octets)

	return addr, strconv.FormatUint(iface, 10)
}

// arpMAC finds addr in the ARP tables of an agent; empty when they do not hold it, with the error of a table that may,
// as it was not read whole.
func arpMAC(ctx context.Context, client snmpclient.Agent, addr netip.Addr) (string, error) {
	var missing error

	addr = addr.WithZone("")
	for _, root := range []string{ipNetToPhysicalPhysAddress, ipNetToMediaPhysAddress} {
		if root == ipNetToMediaPhysAddress && !addr.Is4() {
			break
		}

		var found string

		err := walkNeighborTable(ctx, client, root, func(index, mac string) {
			if found != "" {
				return
			}

			candidate, _ := neighborIndex(index, root == ipNetToPhysicalPhysAddress)
			if candidate.IsValid() && candidate == addr {
				found = mac
			}
		})

		if found != "" {
			return found, nil
		}

		missing = firstError(missing, err)
	}

	return "", missing
}

// macValue reads a MAC address from an octet string, which the agent gives as text when its bytes happen to
// be printable.
func macValue(variable snmpclient.Variable) (string, bool) {
	data, isOctets := octetsOf(variable)
	if !isOctets {
		return "", false
	}

	return macText(data)
}

// Some LLDP agents expose chassis MACs as colon- or hyphen-separated text
// even when the other end reports the same identifier as six raw octets.
func chassisMAC(variable snmpclient.Variable) (string, bool) {
	data, ok := octetsOf(variable)
	if !ok {
		return "", false
	}

	if len(data) == macOctets {
		return macText(data)
	}

	hardware, err := net.ParseMAC(string(data))
	if err != nil {
		return "", false
	}

	return macText(hardware)
}

// octetsOf is the bytes of an OCTET STRING, which the client gives in hexadecimal when they are not text.
func octetsOf(variable snmpclient.Variable) ([]byte, bool) {
	switch variable.Type {
	case snmpclient.TagString:
		return []byte(variable.Value), true
	case snmpclient.TagHexString:
		decoded, err := hex.DecodeString(variable.Value)

		return decoded, err == nil
	default:
		return nil, false
	}
}

// macText writes the six bytes of a MAC address; none for all zeros.
func macText(data []byte) (string, bool) {
	if len(data) != macOctets || slices.Equal(data, make([]byte, macOctets)) {
		return "", false
	}

	return net.HardwareAddr(data).String(), true
}

// localMAC finds addr among the complete entries of this host's ARP table, a file such as /proc/net/arp;
// empty when it is not there or the file cannot be read.
func localMAC(path string, addr netip.Addr) string {
	entries, err := neighbours(path)
	if err != nil {
		return ""
	}

	for _, entry := range entries {
		if entry.ip == addr {
			return entry.mac
		}
	}

	return ""
}

// neighbour is one complete entry of this host's ARP table.
type neighbour struct {
	ip          netip.Addr
	mac, device string
}

// The flags of /proc/net/arp are a hexadecimal mask: ATF_COM marks a complete entry, and ATF_PUBL an address
// this host answers for itself (proxy ARP), which is no neighbour.
const (
	arpComplete  = 0x2
	arpPublished = 0x8
)

// neighbours reads the complete IPv4 entries of this host's ARP table, a file such as /proc/net/arp.
func neighbours(path string) ([]neighbour, error) {
	entries := []neighbour{}

	data, err := os.ReadFile(path) //nolint:gosec // The ARP table of the kernel, or a test file.
	if err != nil {
		return entries, fmt.Errorf("read the ARP table of this host: %w", err)
	}

	// IP address, HW type, flags, HW address, mask and device.
	const columns = 6

	for line := range strings.Lines(string(data)) {
		fields := strings.Fields(line)
		if len(fields) != columns {
			continue
		}

		addr, addrErr := netip.ParseAddr(fields[0])
		flags, flagsErr := strconv.ParseUint(fields[2], 0, 32)

		hardware, macErr := net.ParseMAC(fields[3])
		if addrErr != nil || flagsErr != nil || macErr != nil || !addr.Is4() || len(hardware) != macOctets ||
			flags&arpComplete == 0 || flags&arpPublished != 0 {
			continue
		}

		entries = append(entries, neighbour{ip: addr, mac: hardware.String(), device: fields[columns-1]})
	}

	return entries, nil
}

// vendors names the makers of the OUI prefixes (six hex digits, lower case) from the first of files that
// can be read; prefixes it does not find are left out.
func vendors(files, prefixes []string) map[string]string {
	names := map[string]string{}

	for _, path := range files {
		file, err := os.Open(path) //nolint:gosec // System OUI files, or test files.
		if err != nil {
			continue
		}

		scanner := bufio.NewScanner(file)
		for scanner.Scan() && len(names) < len(prefixes) {
			prefix, name := ouiLine(scanner.Text())
			if _, known := names[prefix]; !known && slices.Contains(prefixes, prefix) {
				names[prefix] = name
			}
		}

		_ = file.Close() //nolint:errcheck // Read only.

		return names
	}

	return names
}

func ouiLine(line string) (string, string) {
	if match := ouiHex.FindStringSubmatch(line); match != nil {
		return strings.ToLower(match[1] + match[2] + match[3]), strings.TrimSpace(match[4])
	}

	if match := ouiPlain.FindStringSubmatch(line); match != nil {
		return strings.ToLower(match[1]), strings.TrimSpace(match[2])
	}

	return "", ""
}

// prefixOf is the OUI of a MAC address written with colons, and whether a maker assigned it.
func prefixOf(mac string) (string, bool) {
	digits := strings.ReplaceAll(mac, ":", "")
	if len(digits) < 2*macOctets {
		return "", false
	}

	first, err := strconv.ParseUint(digits[:2], 16, 8)
	if err != nil || first&localAdministered != 0 {
		return "", false
	}

	return digits[:6], true
}

// makers reads the maker of the globally assigned MAC addresses of macs, by prefix, in one pass over the OUI
// files.
func (f *functions) makers(macs []string) map[string]string {
	prefixes := make([]string, 0, len(macs))

	for _, mac := range macs {
		if prefix, assigned := prefixOf(mac); assigned && !slices.Contains(prefixes, prefix) {
			prefixes = append(prefixes, prefix)
		}
	}

	return vendors(f.vendorFiles, prefixes)
}

// vendorOf names the maker of mac, cut to fit a table.
func vendorOf(names map[string]string, mac string) string {
	prefix, assigned := prefixOf(mac)
	if !assigned {
		return "(local)"
	}

	name := names[prefix]
	if name == "" {
		return "-"
	}

	if runes := []rune(name); len(runes) > vendorWidth {
		return string(runes[:vendorWidth])
	}

	return name
}

// portState shows the state and speed of an interface, such as up 1G or down.
func portState(oper, speed string) string {
	state := map[string]string{"1": "up", "2": "down"}[oper]
	if state == "" {
		return "-"
	}

	megabits, err := strconv.Atoi(speed)
	if state != "up" || err != nil || megabits <= 0 {
		return state
	}

	if megabits >= megabitsPerGiga && megabits%megabitsPerGiga == 0 {
		return state + " " + strconv.Itoa(megabits/megabitsPerGiga) + "G"
	}

	return state + " " + strconv.Itoa(megabits) + "M"
}
