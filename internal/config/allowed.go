package config

import (
	"fmt"
	"net/netip"
	"slices"
	"strings"
)

// Allowed is what a list of the LAN allows: the hosts with an address in Prefixes or a MAC address in MACs. A
// list that is set is checked even when it is empty, which allows none; Set is false for one that is not,
// which checks nothing.
type Allowed struct {
	MACs     []string
	Prefixes []netip.Prefix
	Set      bool
}

// Allows tells whether the host of address addr and MAC address mac is allowed.
func (a *Allowed) Allows(addr netip.Addr, mac string) bool {
	return slices.Contains(a.MACs, mac) ||
		slices.ContainsFunc(a.Prefixes, func(prefix netip.Prefix) bool { return prefix.Contains(addr) })
}

// Covers tells whether a prefix of the list holds the whole of prefix.
func (a *Allowed) Covers(prefix netip.Prefix) bool {
	return slices.ContainsFunc(a.Prefixes, func(listed netip.Prefix) bool {
		return listed.Bits() <= prefix.Bits() && listed.Contains(prefix.Addr())
	})
}

// ServerLists are what the lists of the servers rogue-audit checks allow, and the names under global.lan of
// those that are not set.
type ServerLists struct {
	Unset                      []string
	DHCP, DNS, Routers, DHCPv6 Allowed
	// Gateways are the IPv4 routers DHCP may announce, and Prefixes those hosts may take addresses from.
	Gateways, Prefixes Allowed
}

// Servers reads the lists of the servers rogue-audit checks.
func (l *LAN) Servers() (*ServerLists, error) {
	var lists ServerLists

	for _, list := range []struct {
		into  *Allowed
		read  func([]string) (Allowed, error)
		name  string
		texts []string
	}{
		{&lists.DHCP, ipv4Hosts, "dhcp_servers", l.DHCPServers},
		{&lists.DNS, ipAllowed, "dns_servers", l.DNSServers},
		{&lists.Routers, ipv6Allowed, "ipv6_routers", l.IPv6Routers},
		{&lists.DHCPv6, ipv6Allowed, "dhcpv6_servers", l.DHCPv6Servers},
		{&lists.Gateways, ipv4Allowed, "gateways", l.Gateways},
		{&lists.Prefixes, ipAllowed, "prefixes", l.Prefixes},
	} {
		allowed, err := list.read(list.texts)
		if err != nil {
			return nil, fmt.Errorf("lan %s: %w", list.name, err)
		}

		*list.into = allowed
		if !allowed.Set {
			lists.Unset = append(lists.Unset, list.name)
		}
	}

	return &lists, nil
}

// AllowedScanners is what Scanners allows.
func (l *LAN) AllowedScanners() (Allowed, error) { return ipv4Hosts(l.Scanners) }

// ExemptChanges is what ChangeExempt allows.
func (l *LAN) ExemptChanges() (Allowed, error) {
	return hostsAllowed(l.ChangeExempt, func(netip.Addr) bool { return true }, "IPv4 or IPv6")
}

// KnownHosts is what Known allows.
func (l *LAN) KnownHosts() (Allowed, error) {
	return hostsAllowed(l.Known, func(netip.Addr) bool { return true }, "IPv4 or IPv6")
}

// ExemptDHCP is what DHCPExempt allows.
func (l *LAN) ExemptDHCP() (Allowed, error) { return ipv4Hosts(l.DHCPExempt) }

// validateAllowed reads the lists of the hosts the LAN audits allow, and the ranges of the DHCP server.
func (l *LAN) validateAllowed() error {
	_, err := l.Servers()
	if err != nil {
		return err
	}

	for _, list := range []struct {
		read func() (Allowed, error)
		name string
	}{
		{l.AllowedScanners, "scanners"},
		{l.ExemptChanges, "change_exempt"},
		{l.ExemptDHCP, "dhcp_exempt"},
		{l.KnownHosts, "known"},
	} {
		_, err = list.read()
		if err != nil {
			return fmt.Errorf("lan %s: %w", list.name, err)
		}
	}

	_, err = l.Ranges()
	if err != nil {
		return fmt.Errorf("lan dhcp_ranges: %w", err)
	}

	return nil
}

func ipv4Allowed(texts []string) (Allowed, error) { return prefixesAllowed(texts, ipv4Prefixes) }

// ipAllowed reads IPv4 and IPv6 addresses or prefixes.
func ipAllowed(texts []string) (Allowed, error) { return prefixesAllowed(texts, ipPrefixes) }

// prefixesAllowed is what a list of addresses or prefixes allows, as read reads them; a list the
// configuration leaves out is not set.
func prefixesAllowed(texts []string, read func([]string) ([]netip.Prefix, error)) (Allowed, error) {
	prefixes, err := read(texts)
	if err != nil {
		return Allowed{MACs: nil, Prefixes: nil, Set: false}, err
	}

	return Allowed{MACs: nil, Prefixes: prefixes, Set: texts != nil}, nil
}

func ipv4Hosts(texts []string) (Allowed, error) { return hostsAllowed(texts, netip.Addr.Is4, "IPv4") }

func ipv6Allowed(texts []string) (Allowed, error) { return hostsAllowed(texts, netip.Addr.Is6, "IPv6") }

// hostsAllowed reads MAC addresses and addresses or prefixes of the IP version family tells, which name names.
func hostsAllowed(texts []string, family func(netip.Addr) bool, name string) (Allowed, error) {
	allowed := Allowed{MACs: nil, Prefixes: nil, Set: texts != nil}

	for _, text := range texts {
		if mac, isMAC := EthernetMAC(text); isMAC {
			allowed.MACs = append(allowed.MACs, mac)

			continue
		}

		prefix, isPrefix := addressOrPrefix(text)
		if !isPrefix || !family(prefix.Addr()) || prefix.Addr().Is4In6() {
			return Allowed{MACs: nil, Prefixes: nil, Set: false}, fmt.Errorf(
				"%w: %q is not a MAC address or an %s address or prefix", ErrInvalid, text, name,
			)
		}

		allowed.Prefixes = append(allowed.Prefixes, prefix.Masked())
	}

	return allowed, nil
}

// addressOrPrefix reads an address, as a full-length prefix, or a prefix. An address with a zone, which a
// prefix cannot hold, is none.
func addressOrPrefix(text string) (netip.Prefix, bool) {
	if strings.Contains(text, "/") {
		prefix, err := netip.ParsePrefix(text)

		return prefix, err == nil
	}

	addr, err := netip.ParseAddr(text)
	if err != nil || addr.Zone() != "" {
		return netip.Prefix{}, false
	}

	return netip.PrefixFrom(addr, addr.BitLen()), true
}
