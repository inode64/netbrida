package network

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"time"

	"github.com/vishvananda/netlink"

	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/uniform"
)

// Kinds of the findings about the hosts of lan.hosts.
const (
	// kindHostMAC is another MAC address holding the address of a host.
	kindHostMAC = "host-mac"
	// kindHostIP is the MAC address of a host holding another address and not its own.
	kindHostIP = "host-ip"
	// kindHostOffline is a host unseen for longer than it may be.
	kindHostOffline = "host-offline"
	// kindHostPort is the MAC address of a host learned on another access port than the one it hangs from.
	kindHostPort = "host-port"
)

const (
	// discardPort takes the byte that makes the kernel ask by ARP who holds an address.
	discardPort = 9
	// knockWait bounds the wait for the answers. Linux asks an old entry again after 5 seconds and gives up
	// after 3 more, so the answer comes within this time with the default settings.
	knockWait = 12 * time.Second
	knockPoll = 250 * time.Millisecond
)

// knocker asks hosts of the LAN by ARP who holds their addresses; tests replace what it sends and reads.
type knocker struct {
	send func(ctx context.Context, addr netip.Addr) error
	run  func(ctx context.Context) ([]netlink.Neigh, error)
	wait func(ctx context.Context, pause time.Duration) error
	now  func() time.Time
}

// knock sends a byte to each address and waits until the kernel has its answer: then the ARP table tells who
// holds each address now, not what an entry kept from long ago remembers.
func (k *knocker) knock(ctx context.Context, targets []netip.Addr) error {
	var failed error

	for _, addr := range targets {
		err := k.send(ctx, addr)
		if err != nil {
			failed = errors.Join(failed, fmt.Errorf("ask %s: %w", addr, err))
		}
	}

	deadline := k.now().Add(knockWait)

	for {
		data, err := k.run(ctx)
		if err != nil {
			return errors.Join(failed, err)
		}

		if !unsettled(data, targets) || !k.now().Before(deadline) {
			return errors.Join(failed, err)
		}

		err = k.wait(ctx, knockPoll)
		if err != nil {
			return errors.Join(failed, fmt.Errorf("wait for ARP: %w", err))
		}
	}
}

// unsettled reports whether the kernel still asks who holds one of the targets.
func unsettled(rows []netlink.Neigh, targets []netip.Addr) bool {
	const pending = netlink.NUD_INCOMPLETE | netlink.NUD_DELAY | netlink.NUD_PROBE

	return slices.ContainsFunc(rows, func(row netlink.Neigh) bool {
		addr, valid := netip.AddrFromSlice(row.IP)

		return valid && row.State&pending != 0 && slices.Contains(targets, addr.Unmap())
	})
}

// sendByte sends one byte to the discard port of addr. The kernel queues it while it asks by ARP who holds the
// address, and drops it if nobody answers.
func sendByte(ctx context.Context, addr netip.Addr) error {
	return sendUDP(ctx, netip.AddrPortFrom(addr, discardPort), []byte{0})
}

// hostWatch checks the hosts of lan.hosts: the addresses it asked by ARP before the ARP table was read are those
// whose entries tell who holds them now.
type hostWatch struct {
	scope   *lanScope
	knocked map[netip.Addr]bool
	hosts   []config.Host
	// blind is set when asking failed: entries kept from long ago may then hide a host that left.
	blind bool
}

// watchHosts asks by ARP the addresses of the hosts on the networks of this host, and those where the ARP
// tables put the MAC address of a host, before the ARP table of this host is read.
func (f *functions) watchHosts(
	ctx context.Context, hosts []config.Host, scope *lanScope, view *switchView, notes *noter,
) (*hostWatch, error) {
	watch := &hostWatch{scope: scope, knocked: map[netip.Addr]bool{}, hosts: hosts, blind: false}
	if len(hosts) == 0 {
		return watch, nil
	}

	before, err := neighbours(f.arp)
	if err != nil {
		return nil, err
	}

	targets := watch.targets(before, view)

	err = f.knock(ctx, targets)
	if err != nil {
		watch.blind = true

		notes.notef("lan hosts: asking by ARP failed, offline hosts are not reported: %v", err)
	}

	for _, addr := range targets {
		watch.knocked[addr] = true
	}

	return watch, nil
}

// unchecked are the kinds of findings about the hosts that asking by ARP would have told.
func (w *hostWatch) unchecked() []string {
	if w.blind {
		return []string{kindHostMAC, kindHostIP, kindHostOffline}
	}

	return nil
}

// targets are the addresses to ask: of each host, and those the ARP tables give its MAC address, on the
// networks of this host.
func (w *hostWatch) targets(before []neighbour, view *switchView) []netip.Addr {
	macs := map[string]bool{}
	targets := []netip.Addr{}

	for index := range w.hosts {
		macs[w.hosts[index].HardwareAddr()] = true
		targets = append(targets, w.hosts[index].Addr())
	}

	for _, entry := range before {
		if macs[entry.mac] {
			targets = append(targets, entry.ip)
		}
	}

	for addr, sightings := range view.arp {
		if slices.ContainsFunc(sightings, func(seen arpSighting) bool { return macs[seen.mac] }) {
			targets = append(targets, addr)
		}
	}

	targets = slices.DeleteFunc(
		targets,
		func(addr netip.Addr) bool { return !w.scope.local(addr) || w.scope.own[addr] },
	)
	slices.SortFunc(targets, netip.Addr.Compare)

	return slices.Compact(targets)
}

// findings checks every host against what this run saw, after state took it in.
func (w *hostWatch) findings(batch []observation, view *switchView, state *lanState, now time.Time) []finding {
	answered := map[netip.Addr]observation{}

	for _, seen := range batch {
		if w.knocked[seen.ip] {
			answered[seen.ip] = seen
		}
	}

	found := make([]finding, 0, len(w.hosts))

	for index := range w.hosts {
		host := &w.hosts[index]

		// This host does not answer itself by ARP: it would be offline.
		if w.scope.own[host.Addr()] {
			continue
		}

		holders, addrs := w.sightings(host, answered, view)

		found = append(found, w.foreignMACs(host, holders, view, now)...)
		found = append(found, w.otherAddresses(host, addrs, view, now)...)

		found = append(found, w.offline(host, addrs, view, state, now)...)
		found = append(found, hostPort(host, view, now)...)
	}

	return found
}

// sightings are the MAC addresses holding the address of host and the addresses its MAC address holds: those
// that answered on the networks of this host, and elsewhere what the ARP tables of the switches give.
func (w *hostWatch) sightings(
	host *config.Host, answered map[netip.Addr]observation, view *switchView,
) ([]string, []netip.Addr) {
	addr, mac := host.Addr(), host.HardwareAddr()
	holders := []string{}
	addrs := []netip.Addr{}

	if seen, held := answered[addr]; held {
		holders = append(holders, seen.mac)
	}

	if !w.scope.local(addr) {
		for _, seen := range view.arp[addr] {
			holders = append(holders, seen.mac)
		}
	}

	for other, seen := range answered {
		if seen.mac == mac {
			addrs = append(addrs, other)
		}
	}

	for other, sightings := range view.arp {
		if !w.scope.local(other) &&
			slices.ContainsFunc(sightings, func(seen arpSighting) bool { return seen.mac == mac }) {
			addrs = append(addrs, other)
		}
	}

	slices.Sort(holders)
	slices.SortFunc(addrs, netip.Addr.Compare)

	return slices.Compact(holders), slices.Compact(addrs)
}

// foreignMACs reports the MAC addresses that are not the one of host holding its address.
func (w *hostWatch) foreignMACs(host *config.Host, holders []string, view *switchView, now time.Time) []finding {
	if !host.Watches(config.WatchMAC) {
		return nil
	}

	found := []finding{}

	for _, holder := range holders {
		if holder == host.HardwareAddr() || w.scope.expects(host.Addr(), holder) {
			continue
		}

		found = append(found, finding{
			At: now, Severity: severityAlert, Kind: kindHostMAC, IP: host.Addr().String(), MAC: holder,
			Previous: host.HardwareAddr(), Interface: "", Where: view.accessPlace(holder),
			Detail: host.Name() + " is held by " + holder + ", not by its MAC address " + host.HardwareAddr(),
		})
	}

	return found
}

// otherAddresses reports the MAC address of host holding other addresses and not its own, unless lan.hosts or
// lan.expected give it those addresses too.
func (w *hostWatch) otherAddresses(host *config.Host, addrs []netip.Addr, view *switchView, now time.Time) []finding {
	if !host.Watches(config.WatchIP) || slices.Contains(addrs, host.Addr()) {
		return nil
	}

	found := []finding{}
	mac := host.HardwareAddr()

	for _, addr := range addrs {
		given := slices.ContainsFunc(w.hosts, func(other config.Host) bool {
			return other.HardwareAddr() == mac && other.Addr() == addr
		})
		if given || w.scope.expects(addr, mac) {
			continue
		}

		found = append(found, finding{
			At: now, Severity: severityAlert, Kind: kindHostIP, IP: addr.String(), MAC: mac, Previous: "",
			Interface: "", Where: view.accessPlace(mac),
			Detail: host.Name() + " holds " + addr.String() + " instead of its address",
		})
	}

	return found
}

// offline reports host when no source saw its MAC address now and the ARP table of this host has not for longer
// than it may go unseen. Elsewhere than on the networks of this host only the switches tell, when all answered.
func (w *hostWatch) offline(
	host *config.Host, addrs []netip.Addr, view *switchView, state *lanState, now time.Time,
) []finding {
	mac := host.HardwareAddr()

	if !host.Watches(config.WatchOffline) || len(addrs) > 0 || view.learned[mac] {
		return nil
	}

	elsewhere := !w.scope.local(host.Addr())
	if w.blind || elsewhere && (len(view.where) == 0 || len(view.partial) > 0 || !view.tells(host)) {
		return nil
	}

	var last time.Time

	for _, known := range state.Pairs {
		if known.MAC == mac && known.LastSeen.After(last) {
			last = known.LastSeen
		}
	}

	if !last.IsZero() && now.Sub(last) < host.Unseen() {
		return nil
	}

	detail := host.Name() + " has not been seen"
	if !last.IsZero() {
		detail += " since " + uniform.LocalTime(last)
	}

	return []finding{{
		At: now, Severity: severityAlert, Kind: kindHostOffline, IP: host.Addr().String(), MAC: mac, Previous: "",
		Interface: "", Where: "", Detail: detail,
	}}
}

// hostPort reports the MAC address of host learned on another access port than the one lan.hosts gives it: a
// device that takes the MAC address of another hangs elsewhere, and the switches learn it where it sent last.
// A switch that did not answer, or that has no forwarding table, leaves the MAC addresses behind it on the port
// toward it, so then nothing is reported.
func hostPort(host *config.Host, view *switchView, now time.Time) []finding {
	mac := host.HardwareAddr()
	place, learned := view.where[mac]

	if host.Switch == "" || !host.Watches(config.WatchPort) || !learned || place.uplink || !view.tells(host) {
		return nil
	}

	for at := &place; at != nil; at = at.rival {
		if listedPort([]config.Uplink{{Switch: host.Switch, Port: host.Port}}, at.device, at.port, at.number) {
			return nil
		}
	}

	return []finding{{
		At: now, Severity: severityAlert, Kind: kindHostPort, IP: host.Addr().String(), MAC: mac,
		Previous: host.Switch + " " + host.Port, Interface: "", Where: place.place,
		Detail: host.Name() + " is on " + place.place + ", not on " + host.Switch + " port " + host.Port,
	}}
}

// tells whether every switch that may know the port of host told it: all answered, and the one lan.hosts gives
// host was asked and has a forwarding table, or, when it gives none, each of them has.
func (v *switchView) tells(host *config.Host) bool {
	if len(v.unanswered) > 0 || host.Switch != "" && !v.asked[host.Switch] {
		return false
	}

	return !slices.ContainsFunc(v.blind, func(name string) bool { return host.Switch == "" || host.Switch == name })
}
