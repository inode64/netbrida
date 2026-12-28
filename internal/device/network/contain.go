package network

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/switches"
	"github.com/inode64/netbrida/internal/device/switches/snmpports"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/hostlookup"
	"github.com/inode64/netbrida/internal/leases"
)

const paramConfirm = "confirm"

// errContain tells that contain proposes and changes nothing, and why.
var errContain = errors.New("not contained")

func refuse(format string, args ...any) error {
	return fmt.Errorf("%w: %s", errContain, fmt.Sprintf(format, args...))
}

func (f *functions) containSpec() *action.Spec {
	contain := spec("contain", "Find the access port a device hangs from, such as the one a finding of "+
		"rogue-audit, poison-audit, arp-audit or canary-audit names by its MAC address, and propose turning "+
		"that port off; without confirm it changes nothing. It reads by SNMP the forwarding tables of every "+
		"switch you may read, takes the port without an LLDP neighbor that holds the fewest MAC addresses, and "+
		"asks the interfaces function of that switch for the name port-state gives the port. It refuses a "+
		"port of global.lan.uplinks or shared_ports, one that holds more MAC addresses than "+
		"global.lan.max_port_macs, this host, a device of the configuration, a server or a router the lists "+
		"of global.lan allow, by MAC address or by its address in the ARP tables of this host and the switches, "+
		"an address several MAC addresses hold, and a search where a switch did not answer; it warns of one "+
		"that gives no forwarding table to rely on. With confirm set to the switch and the port the "+
		"proposal named, and write access to that "+
		"switch, it runs port-state there with state disable, which checks the change and does not save it: "+
		"a restart of the switch turns the port on again, as port-state with state enable does. Nothing runs "+
		"it on its own: ask the user before you give confirm.",
		f.contain,
		param(paramMAC, action.String, false, "Whole MAC address of the device, as a finding gives it."),
		param(paramIP, action.String, false, "Its IP address or unique DHCP/DNS name, instead of mac, when a "+
			"single MAC address holds it."),
		param(paramConfirm, action.String, false, "The switch and the port the proposal named, such as "+
			"\"sw1 Gi1/0/5\": turn that port off. Needs write access."),
	)
	contain.Change = &action.Change{
		Level: config.LevelWrite, Asked: func(args action.Args) bool { return args.Has(paramConfirm) },
	}

	return contain
}

// contained is the device contain looks for and the port it found it on.
type contained struct {
	// addrs are the addresses the ARP tables of this host and of the switches give the MAC address, and the one
	// asked for, and tables who gives each.
	addrs  []netip.Addr
	tables map[netip.Addr][]string
	// others are the other MAC addresses that hang from the port.
	others []string
	mac    string
	// native is the name port-state gives the port, and status what interfaces tells of it.
	native, status string
	at             edge
}

func (f *functions) contain(ctx context.Context, req *action.Request) error {
	mac, addr, err := containQuery(ctx, req)
	if err != nil {
		return err
	}

	if !readableSwitch(req) {
		return refuse("the configuration has no switch you may read, so the port of the device is not known")
	}

	view, err := f.readSwitches(ctx, req, &noter{req: req, notes: nil}, "contain")
	if err != nil {
		return err
	}

	target, err := f.containTarget(req, view, mac, addr)
	if err != nil {
		return err
	}

	err = f.protected(ctx, req, target)
	if err != nil {
		return err
	}

	err = target.place(req, view)
	if err != nil {
		return err
	}

	err = target.name(ctx, req, view)
	if err != nil {
		return err
	}

	target.describe(req, view)

	if !req.Args.Has(paramConfirm) {
		target.propose(req)

		return nil
	}

	return target.turnOff(ctx, req)
}

// containQuery reads mac or ip: a whole MAC address, or an address.
func containQuery(ctx context.Context, req *action.Request) (string, netip.Addr, error) {
	addr, err := ipQuery(ctx, req, req.Args.String(paramIP))
	if err != nil {
		return "", netip.Addr{}, err
	}

	value := req.Args.String(paramMAC)
	if (value == "") != addr.IsValid() {
		return "", netip.Addr{}, fmt.Errorf("%w: give mac or ip, the one of the device to contain",
			action.ErrArguments)
	}

	if value == "" {
		return "", addr, nil
	}

	hardware, err := wakeMAC(value)
	if err != nil {
		return "", netip.Addr{}, fmt.Errorf("%w: mac must be a whole MAC address of one host, as a finding gives it",
			action.ErrArguments)
	}

	return hardware.String(), netip.Addr{}, nil
}

// containTarget is the device of MAC address mac, or the one that holds addr, with the addresses this host and
// the switches know it by.
func (f *functions) containTarget(
	req *action.Request, view *switchView, mac string, addr netip.Addr,
) (*contained, error) {
	entries, err := neighbours(f.arp)
	if err != nil {
		return nil, err
	}

	target := &contained{
		addrs: nil, tables: map[netip.Addr][]string{}, others: nil, mac: mac, native: "", status: "",
		at: edge{place: "", device: "", port: "", number: 0, count: 0, named: false, rival: nil},
	}

	if addr.IsValid() {
		target.mac, err = holder(req, view, entries, addr)
		if err != nil {
			return nil, err
		}
	}

	for _, entry := range entries {
		if entry.mac == target.mac {
			target.tables[entry.ip] = append(target.tables[entry.ip], thisHost)
		}
	}

	for held, sightings := range view.arp {
		for _, seen := range sightings {
			if seen.mac == target.mac {
				target.tables[held] = append(target.tables[held], seen.device)
			}
		}
	}

	target.addrs = slices.SortedFunc(maps.Keys(target.tables), netip.Addr.Compare)

	return target, nil
}

// holder is the MAC address the ARP tables of this host and of the switches give addr, when they agree: two
// MAC addresses for one address is what a host that answers for another leaves.
func holder(req *action.Request, view *switchView, entries []neighbour, addr netip.Addr) (string, error) {
	holders := map[string][]string{}

	for _, entry := range entries {
		if entry.ip == addr {
			holders[entry.mac] = append(holders[entry.mac], thisHost)
		}
	}

	for _, seen := range view.arp[addr] {
		holders[seen.mac] = append(holders[seen.mac], seen.device)
	}

	macs := slices.Sorted(maps.Keys(holders))

	switch len(macs) {
	case 0:
		return "", refuse("no ARP table of this host or of the switches holds %s: give the mac of the device", addr)
	case 1:
		req.Printf("%s is %s", addr, inTables(macs[0], listed(holders[macs[0]])))

		return macs[0], nil
	}

	told := make([]string, 0, len(macs))
	for _, held := range macs {
		told = append(told, inTables(held, listed(holders[held])))
	}

	return "", refuse("%s has the MAC addresses %s, so one may answer for the other: give the mac of the one to "+
		"contain", addr, listed(told))
}

// protected refuses the devices the network needs: this host, those of the configuration and the servers and
// routers the lists of global.lan allow. A host that answers for one of them holds its address too, so the
// refusal tells the address and the table.
func (f *functions) protected(ctx context.Context, req *action.Request, target *contained) error {
	owned, err := f.own()
	if err != nil {
		return err
	}

	for _, local := range owned {
		if local.mac == target.mac {
			return refuse("%s is this host, its interface %s", target.mac, local.name)
		}
	}

	err = f.configuredDevice(ctx, req, target)
	if err != nil {
		return err
	}

	lists, err := req.Config.Global.LAN.Servers()
	if err != nil {
		return fmt.Errorf("contain: %w", err)
	}

	for _, list := range []struct {
		allowed *config.Allowed
		name    string
	}{
		{&lists.DHCP, "dhcp_servers"},
		{&lists.DNS, "dns_servers"},
		{&lists.Gateways, "gateways"},
		{&lists.Routers, "ipv6_routers"},
		{&lists.DHCPv6, "dhcpv6_servers"},
	} {
		// Without an address the MAC address alone is looked up.
		if list.allowed.Allows(netip.Addr{}, target.mac) {
			return refuse("global.lan.%s allows %s: it is a server or a router of this network", list.name,
				target.mac)
		}

		for _, addr := range target.addrs {
			if list.allowed.Allows(addr, target.mac) {
				return refuse(
					"global.lan.%s allows %s, which the ARP table of %s gives %s: it is a server or a router "+
						"of this network, or a host that answers for it",
					list.name,
					addr,
					listed(target.tables[addr]),
					target.mac,
				)
			}
		}
	}

	return nil
}

// configuredDevice refuses a device of the configuration, known by its address. One the caller may not read is
// refused too, but neither named nor told by the address it is configured with.
func (f *functions) configuredDevice(ctx context.Context, req *action.Request, target *contained) error {
	leased, err := f.leasedTo(req, target.mac)
	if err != nil {
		req.Printf("the DHCP leases were not read, so make sure that %s is not a device of the configuration: %v",
			target.mac, err)
	}

	for _, name := range req.Config.Names() {
		device, deviceErr := req.Config.Device(name)
		if deviceErr != nil {
			continue
		}

		host, _ := device.HostPort("")
		held, lookupErr := hostlookup.Lookup(ctx, req.Config, host)

		why := fmt.Sprintf(": %v", lookupErr)

		if !req.Reads(device) {
			// The error quotes the address.
			name, why = "a device you may not read", ""
		}

		if lookupErr != nil {
			req.Printf("the address of %s is not known, so make sure that %s is not it%s", name, target.mac, why)

			continue
		}

		if tables := target.tables[held.IP]; len(tables) > 0 {
			return refuse("%s is %s, a device of the configuration, by its address %s in the ARP table of %s",
				target.mac, name, held.IP, listed(tables))
		}

		if held.MAC == target.mac || leased[held.IP] {
			return refuse("%s is %s, a device of the configuration, by its DHCP lease", target.mac, name)
		}
	}

	return nil
}

// leasedTo are the addresses the DHCP server of this host leases to mac now: a device configured by its address and
// not by a name is known by them when no ARP table holds it.
func (f *functions) leasedTo(req *action.Request, mac string) (map[netip.Addr]bool, error) {
	held := map[netip.Addr]bool{}
	entries, _, err := leases.Read(req.Config.Global.DHCP, f.leaseFiles, f.now())

	for _, entry := range entries {
		addr, parseErr := netip.ParseAddr(entry.IP)
		if parseErr == nil && entry.MAC == mac && entry.Status == leases.Active {
			held[addr.Unmap()] = true
		}
	}

	if err != nil {
		return held, fmt.Errorf("contain: %w", err)
	}

	return held, nil
}

// place finds the access port the device hangs from, and refuses the ports that are not of a single host.
func (c *contained) place(req *action.Request, view *switchView) error {
	switch {
	case len(view.asked) == 0:
		return refuse("no switch was read, so the port of %s is not known", c.mac)
	case len(view.unanswered) > 0:
		return refuse("%s did not answer: without every switch, the port nearest %s is not known",
			listed(view.unanswered), c.mac)
	}

	where, known := view.where[c.mac]
	if !known {
		return refuse("no switch learned %s on a port without an LLDP neighbor: it is silent, or hangs from a "+
			"switch that is not read or from a port a switch or a router announces itself on", c.mac)
	}

	lan := &req.Config.Global.LAN
	most := portLimit(lan)

	// Of two ports with as many addresses, the one that leads to the other switch is not where the device hangs.
	if where.rival != nil && listedPort(lan.Uplinks, where.device, where.port, where.number) {
		where = *where.rival
	}

	switch {
	case listedPort(lan.Uplinks, where.device, where.port, where.number):
		return refuse("%s hangs from %s, a port of global.lan.uplinks: the way toward this host", c.mac, where.place)
	case listedPort(lan.SharedPorts, where.device, where.port, where.number):
		return refuse("%s hangs from %s, a port of global.lan.shared_ports, where several hosts hang on purpose: "+
			"turning it off cuts them all", c.mac, where.place)
	case where.count > most:
		return refuse("%s hangs from %s, which holds %d MAC addresses, more than global.lan.max_port_macs (%d) "+
			"takes for an access port: it may lead to a switch that is not read; find the device behind it",
			c.mac, where.place, where.count, most)
	case where.rival != nil &&
		!listedPort(lan.Uplinks, where.rival.device, where.rival.port, where.rival.number):
		return refuse("%s hangs from %s or from %s, which hold as many MAC addresses: one of them leads to the other "+
			"switch; list that one in global.lan.uplinks", c.mac, where.place, where.rival.place)
	}

	c.at, c.others = where, view.alongside(c.mac, where.place)

	return nil
}

// alongside are the other MAC addresses that hang from place, in order.
func (v *switchView) alongside(mac, place string) []string {
	var others []string

	for other, at := range v.where {
		if other != mac && (at.place == place || at.rival != nil && at.rival.place == place) {
			others = append(others, other)
		}
	}

	slices.Sort(others)

	return others
}

// name asks the switch how its port functions name the port: SNMP and the web or the console of a switch
// name the same port in different ways.
func (c *contained) name(ctx context.Context, req *action.Request, view *switchView) error {
	byHand := "turn it off yourself with the port-state function of " + c.at.device

	if !c.at.named {
		return refuse("%s hangs from %s, a port SNMP gives no name: %s", c.mac, c.at.place, byHand)
	}

	var out bytes.Buffer

	err := req.Call(ctx, c.at.device, uniform.Interfaces, action.NewArgs(), &out)
	if err != nil {
		return fmt.Errorf("contain: interfaces of %s: %w", c.at.device, err)
	}

	ports := uniform.ReadPorts(out.String())
	names := make([]string, 0, len(ports))
	states := map[string]string{}

	for _, port := range ports {
		names = append(names, port.Name)
		states[port.Name] = port.Status
	}

	native, found := snmpports.NativePort(names, view.names[c.at.device], c.at.port)
	if !found {
		return refuse("%s hangs from %s, which is no single port of those the interfaces function of %s lists: %s",
			c.mac, c.at.place, c.at.device, byHand)
	}

	c.native, c.status = native, states[native]

	return nil
}

// describe tells where the device is and what else hangs there.
func (c *contained) describe(req *action.Request, view *switchView) {
	device := c.mac

	if len(c.addrs) > 0 {
		addrs := make([]string, 0, len(c.addrs))
		for _, addr := range c.addrs {
			addrs = append(addrs, addr.String())
		}

		device += " (" + listed(addrs) + ")"
	}

	for _, name := range view.blind {
		req.Printf(
			"%s tells no port of any MAC address: if it hangs from the port below, so may the device, and turning "+
				"the port off cuts all of it",
			name,
		)
	}

	company := "alone on the port"

	if len(c.others) > 0 {
		shown := slices.Clone(c.others[:min(len(c.others), listedMACs)])
		if more := len(c.others) - len(shown); more > 0 {
			shown = append(shown, strconv.Itoa(more)+" more")
		}

		company = "on a port that also holds " + listed(shown) + ", cut from the network with it"
	}

	req.Printf("%s hangs from %s port %s, %s for port-state, %s, %s", device, c.at.device, c.at.port, c.native,
		c.status, company)
}

// confirmation is what confirm must say to turn the port off: what the proposal named.
func (c *contained) confirmation() string { return c.at.device + " " + c.native }

func (c *contained) enable() string {
	return fmt.Sprintf("to turn it on again: port-state of %s with port %s and state enable", c.at.device, c.native)
}

func (c *contained) propose(req *action.Request) {
	req.Printf("nothing changed. Turning the port off cuts every host on it from the network; port-state checks "+
		"the change and does not save it, so a restart of %s turns the port on again", c.at.device)
	req.Printf("to turn it off: contain with mac %s and confirm %q, with write access to %s", c.mac,
		c.confirmation(), c.at.device)
	req.Printf("%s", c.enable())
}

// turnOff runs port-state on the switch when confirm names the port found now: the device may have moved
// since the proposal.
func (c *contained) turnOff(ctx context.Context, req *action.Request) error {
	confirmed := strings.Join(strings.Fields(req.Args.String(paramConfirm)), " ")
	if confirmed != c.confirmation() {
		return refuse("confirm names %q and %s hangs from %q now: read the proposal again", confirmed, c.mac,
			c.confirmation())
	}

	args := action.NewArgs()
	args.Set(switches.ParamPort, c.native)
	args.Set(uniform.ParamState, uniform.StateDisable)

	var out bytes.Buffer

	err := req.Call(ctx, c.at.device, switches.PortState, args, &out)

	_, writeErr := req.Write(out.Bytes())

	if err != nil {
		return fmt.Errorf("contain: port-state of %s: %w", c.at.device, err)
	}

	if writeErr != nil {
		return writeErr
	}

	req.Printf("%s", c.enable())

	return nil
}
