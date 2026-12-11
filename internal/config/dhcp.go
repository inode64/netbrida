package config

import (
	"encoding/binary"
	"fmt"
	"net/netip"
	"path/filepath"
	"strings"
)

// DHCP selects a local, read-only lease database for address lookups.
type DHCP struct {
	Type string `yaml:"type"`
	DB   string `yaml:"db"`
}

// Supported lease formats, automatic discovery and the explicit opt-out.
const (
	DHCPAuto    = "auto"
	DHCPNone    = "none"
	DHCPISC     = "isc-dhcpd"
	DHCPDnsmasq = "dnsmasq"
)

// Validate rejects ambiguous database formats and paths relative to a caller's working directory.
func (d DHCP) Validate() error {
	switch d.Type {
	case "", DHCPAuto, DHCPNone, DHCPISC, DHCPDnsmasq:
	default:
		return fmt.Errorf("%w: dhcp type must be auto, none, isc-dhcpd or dnsmasq", ErrInvalid)
	}

	if d.DB != "" {
		if d.Type != DHCPISC && d.Type != DHCPDnsmasq {
			return fmt.Errorf("%w: dhcp db requires an explicit isc-dhcpd or dnsmasq type", ErrInvalid)
		}

		if !filepath.IsAbs(d.DB) {
			return fmt.Errorf("%w: dhcp db must be an absolute path", ErrInvalid)
		}
	}

	return nil
}

// AddressRange is the IPv4 addresses from First to Last, both included.
type AddressRange struct {
	First netip.Addr
	Last  netip.Addr
}

// Contains tells whether addr is in the range.
func (r *AddressRange) Contains(addr netip.Addr) bool {
	return addr.Is4() && r.First.Compare(addr) <= 0 && addr.Compare(r.Last) <= 0
}

// String writes the range as first-last, or one address.
func (r *AddressRange) String() string {
	if r.First == r.Last {
		return r.First.String()
	}

	return r.First.String() + "-" + r.Last.String()
}

// Ranges reads DHCPRanges: first-last, an address or a prefix, all IPv4.
func (l *LAN) Ranges() ([]AddressRange, error) {
	ranges := make([]AddressRange, 0, len(l.DHCPRanges))

	for _, text := range l.DHCPRanges {
		read, valid := addressRange(text)
		if !valid {
			return nil, fmt.Errorf("%w: %q is not an IPv4 range first-last, address or prefix", ErrInvalid, text)
		}

		ranges = append(ranges, read)
	}

	return ranges, nil
}

func addressRange(text string) (AddressRange, bool) {
	first, last, isRange := strings.Cut(text, "-")
	if isRange {
		from, fromErr := netip.ParseAddr(strings.TrimSpace(first))
		to, toErr := netip.ParseAddr(strings.TrimSpace(last))

		return AddressRange{First: from, Last: to}, fromErr == nil && toErr == nil && from.Is4() && to.Is4() &&
			from.Compare(to) <= 0
	}

	prefix, isPrefix := addressOrPrefix(text)
	if !isPrefix || !prefix.Addr().Is4() {
		return AddressRange{First: netip.Addr{}, Last: netip.Addr{}}, false
	}

	// The host bits of the prefix, all set, give its last address.
	octets := prefix.Masked().Addr().As4()
	binary.BigEndian.PutUint32(octets[:], binary.BigEndian.Uint32(octets[:])|^uint32(0)>>prefix.Bits())

	return AddressRange{First: prefix.Masked().Addr(), Last: netip.AddrFrom4(octets)}, true
}
