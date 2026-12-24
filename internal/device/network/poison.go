package network

import (
	"context"
	"maps"
	"net"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/action"
)

// kindNamePoison is a host that answers LLMNR, NBT-NS or mDNS queries for names no host holds, as poisoners
// such as Responder do to draw the logins of the hosts that ask.
const kindNamePoison = "name-poison"

// defaultNameWait is how long poison-audit waits for answers, which come within a second.
const defaultNameWait = 2 * time.Second

// universalBit is the bit of the first octet of a MAC address that modified EUI-64 flips.
const universalBit = 0x02

func (f *functions) poisonAuditSpec() *action.Spec {
	return spec("poison-audit", "Look for hosts that answer LLMNR, NBT-NS or mDNS queries for names no host "+
		"holds, or for wpad, as poisoners such as Responder do to draw the logins and the web traffic of the "+
		"hosts that ask, and report each as an alert. From the first address of each interface it audits it "+
		"asks a random name and wpad by LLMNR and mDNS, to their multicast groups, and by NBT-NS, broadcast on "+
		"its network, and from its IPv6 link-local address by LLMNR and mDNS to their IPv6 groups, and reads "+
		"the answers for duration. It needs no privileges, but a firewall on this host must let the answers "+
		"in: they come from the address of the host that answers, not from the one asked.",
		f.poisonAudit,
		slices.Concat([]action.Param{
			interfaceParam(),
			param(paramDuration, action.String, false, "How long to wait for answers (default 2s, 1s to 30s)."),
		}, reportParams())...,
	)
}

// nameHost is an address that answered on an interface.
type nameHost struct {
	addr  netip.Addr
	iface string
}

func (f *functions) poisonAudit(ctx context.Context, req *action.Request) error {
	scope, err := f.scope(req)
	if err != nil {
		return err
	}

	wait, err := duration(req, paramDuration, defaultNameWait, leastOffers, mostOffers)
	if err != nil {
		return err
	}

	sources, err := f.nameSources(scope)
	if err != nil {
		return err
	}

	probe, err := f.poison(ctx, sources, wait)
	if err != nil {
		return err
	}

	notes := &noter{req: req, notes: []string{}}

	for _, source := range sources {
		asked := "LLMNR and mDNS"
		if source.broadcast.IsValid() {
			asked = "LLMNR, NBT-NS and mDNS"
		}

		notes.notef("%s: names no host holds and wpad asked by %s from %s", source.iface, asked, source.addr)
	}

	for _, note := range probe.notes {
		notes.notef("%s", note)
	}

	found, err := f.poisoners(ctx, probe.answers, scope, notes)
	if err != nil {
		return err
	}

	report := f.settle("poison-audit", found, nil)

	return report.finish(ctx, req, &report, notes, nil, "")
}

// nameSources are the first address of each interface audited, with the broadcast address of its network,
// and its IPv6 link-local address, when it has one.
func (f *functions) nameSources(scope *lanScope) ([]nameSource, error) {
	owned, err := f.own()
	if err != nil {
		return nil, err
	}

	sources := make([]nameSource, 0, len(scope.interfaces))

	for _, local := range owned {
		if !scope.interfaces[local.name] || len(local.addrs) == 0 {
			continue
		}

		source := nameSource{iface: local.name, addr: local.addrs[0], broadcast: netip.Addr{}}

		for _, network := range local.nets {
			if network.Contains(source.addr) && network.Bits() < pointToPoint {
				source.broadcast = subnetBroadcast(network)
			}
		}

		sources = append(sources, source)

		// An interface may have an IPv4 link-local address too.
		link := slices.IndexFunc(local.addrs, func(addr netip.Addr) bool {
			return addr.Is6() && addr.IsLinkLocalUnicast()
		})
		if link >= 0 {
			sources = append(sources, nameSource{
				iface: local.name, addr: local.addrs[link].WithZone(local.name), broadcast: netip.Addr{},
			})
		}
	}

	return sources, nil
}

// poisoners reports each address that answered, with the protocols it answered by and its MAC address.
func (f *functions) poisoners(
	ctx context.Context, answers []nameAnswer, scope *lanScope, notes *noter,
) ([]finding, error) {
	if len(answers) == 0 {
		return nil, nil
	}

	// Each host has the protocols it answered by for names no host holds, and those for wpad.
	byHost := map[nameHost][2][]string{}

	var addrs []netip.Addr

	for _, answer := range answers {
		host := nameHost{iface: answer.iface, addr: answer.from}

		asked := 0
		if answer.wpad {
			asked = 1
		}

		heard := byHost[host]
		heard[asked] = append(heard[asked], answer.protocol)
		byHost[host] = heard

		addrs = append(addrs, answer.from)
	}

	held, err := f.macsOf(ctx, addrs, scope, notes)
	if err != nil {
		return nil, err
	}

	now := f.now()
	found := make([]finding, 0, len(byHost))

	for _, host := range slices.SortedFunc(maps.Keys(byHost), func(left, right nameHost) int {
		return strings.Compare(left.iface, right.iface)
	}) {
		mac := held[host.addr].mac
		if mac == "" {
			mac = eui64MAC(host.addr)
		}

		found = append(found, finding{
			At: now, Severity: severityAlert, Kind: kindNamePoison, IP: host.addr.String(), MAC: mac, Previous: "",
			Interface: host.iface, Where: "", Detail: poisonDetail(byHost[host]),
		})
	}

	return found, nil
}

// poisonDetail tells the protocols a host answered by for names no host holds, and those it answered by for
// wpad.
func poisonDetail(protocols [2][]string) string {
	var parts []string

	names, wpad := protocols[0], protocols[1]
	if len(names) > 0 {
		parts = append(parts, "answers "+listed(slices.Compact(slices.Sorted(slices.Values(names))))+
			" queries for names no host holds")
	}

	if len(wpad) > 0 {
		parts = append(parts, "answers "+listed(slices.Compact(slices.Sorted(slices.Values(wpad))))+
			" queries for wpad, which draws the web traffic of the hosts that take it as their proxy")
	}

	return strings.Join(parts, "; ")
}

// eui64MAC is the MAC address an IPv6 address was made from by modified EUI-64 (RFC 4291, appendix A): ff:fe in
// the middle of the interface identifier, and the universal bit flipped. Empty for an address made otherwise,
// such as the random ones of Windows.
func eui64MAC(addr netip.Addr) string {
	octets := addr.As16()
	if !addr.Is6() || addr.Is4In6() || string(octets[11:13]) != "\xff\xfe" {
		return ""
	}

	return net.HardwareAddr{
		octets[8] ^ universalBit,
		octets[9],
		octets[10],
		octets[13],
		octets[14],
		octets[15],
	}.String()
}

// macsOf gives the MAC address the ARP table holds for each address. Those on the networks audited that it
// lacks are asked by ARP first: an answer sent to a group leaves no entry.
func (f *functions) macsOf(
	ctx context.Context, addrs []netip.Addr, scope *lanScope, notes *noter,
) (map[netip.Addr]neighbour, error) {
	held, err := heldBy(f.arp)
	if err != nil {
		return nil, err
	}

	missing := slices.Compact(slices.SortedFunc(slices.Values(addrs), netip.Addr.Compare))
	missing = slices.DeleteFunc(missing, func(addr netip.Addr) bool {
		return held[addr].mac != "" || !scope.local(addr)
	})

	if len(missing) == 0 {
		return held, nil
	}

	err = f.knock(ctx, missing)
	if err != nil {
		notes.notef("asking by ARP who answered: %v", err)
	}

	return heldBy(f.arp)
}

// heldBy reads the entry of each address of the ARP table.
func heldBy(path string) (map[netip.Addr]neighbour, error) {
	entries, err := neighbours(path)
	if err != nil {
		return nil, err
	}

	held := make(map[netip.Addr]neighbour, len(entries))
	for _, entry := range entries {
		held[entry.ip] = entry
	}

	return held, nil
}

// listed joins words as a sentence does.
func listed(words []string) string {
	last := len(words) - 1
	if last < 1 {
		return strings.Join(words, "")
	}

	return strings.Join(words[:last], ", ") + " and " + words[last]
}
