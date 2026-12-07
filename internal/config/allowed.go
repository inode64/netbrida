package config

import (
	"fmt"
	"net"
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

// AllowedDHCP is what DHCPServers allows.
func (l *LAN) AllowedDHCP() (Allowed, error) { return ipv4Allowed(l.DHCPServers) }

// AllowedDNS is what DNSServers allows.
func (l *LAN) AllowedDNS() (Allowed, error) { return ipv4Allowed(l.DNSServers) }

// AllowedRouters is what IPv6Routers allows.
func (l *LAN) AllowedRouters() (Allowed, error) {
	return hostsAllowed(l.IPv6Routers, netip.Addr.Is6, "IPv6")
}

// AllowedDHCPv6 is what DHCPv6Servers allows.
func (l *LAN) AllowedDHCPv6() (Allowed, error) {
	return hostsAllowed(l.DHCPv6Servers, netip.Addr.Is6, "IPv6")
}

// AllowedScanners is what Scanners allows.
func (l *LAN) AllowedScanners() (Allowed, error) {
	return hostsAllowed(l.Scanners, netip.Addr.Is4, "IPv4")
}

// validateAllowed reads the lists of the hosts the LAN audits allow.
func (l *LAN) validateAllowed() error {
	for _, list := range []struct {
		read func() (Allowed, error)
		name string
	}{
		{l.AllowedDHCP, "dhcp_servers"},
		{l.AllowedDNS, "dns_servers"},
		{l.AllowedRouters, "ipv6_routers"},
		{l.AllowedDHCPv6, "dhcpv6_servers"},
		{l.AllowedScanners, "scanners"},
	} {
		_, err := list.read()
		if err != nil {
			return fmt.Errorf("lan %s: %w", list.name, err)
		}
	}

	return nil
}

func ipv4Allowed(texts []string) (Allowed, error) {
	prefixes, err := ipv4Prefixes(texts)
	if err != nil {
		return Allowed{MACs: nil, Prefixes: nil, Set: false}, err
	}

	return Allowed{MACs: nil, Prefixes: prefixes, Set: texts != nil}, nil
}

// hostsAllowed reads MAC addresses and addresses or prefixes of the IP version family tells, which name names.
func hostsAllowed(texts []string, family func(netip.Addr) bool, name string) (Allowed, error) {
	allowed := Allowed{MACs: nil, Prefixes: nil, Set: texts != nil}

	for _, text := range texts {
		hardware, err := net.ParseMAC(text)
		if err == nil && len(hardware) == macLength {
			allowed.MACs = append(allowed.MACs, hardware.String())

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
