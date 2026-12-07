package config

import (
	"fmt"
	"path/filepath"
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
