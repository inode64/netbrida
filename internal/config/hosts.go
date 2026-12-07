package config

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"time"
)

// What arp-audit can report about a host of lan.hosts.
const (
	WatchIP      = "ip"
	WatchMAC     = "mac"
	WatchOffline = "offline"
)

// Bounds of how long a host may go unseen before it is offline.
const (
	defaultOfflineAfter = 10 * time.Minute
	leastOfflineAfter   = time.Minute
	mostOfflineAfter    = 24 * time.Hour
)

// Host is a station of the LAN with the address and the MAC address it must have: arp-audit reports another MAC
// address holding its address, its MAC address on another address and a host that does not answer.
type Host struct {
	Description string `yaml:"description"`
	IP          string `yaml:"ip"`
	MAC         string `yaml:"mac"`
	// Watch lists what is reported, as alerts: ip, mac and offline; every one when empty.
	Watch []string `yaml:"watch"`
	// OfflineAfter is how long the host may go unseen before it is offline, 10 minutes by default.
	OfflineAfter time.Duration `yaml:"offline_after"`
}

// Addr is the address of the host, which the configuration validated.
func (h *Host) Addr() netip.Addr {
	addr, err := netip.ParseAddr(h.IP)
	if err != nil {
		return netip.Addr{}
	}

	return addr
}

// HardwareAddr is the MAC address of the host in the form net.HardwareAddr writes, lower case with colons.
func (h *Host) HardwareAddr() string {
	hardware, err := net.ParseMAC(h.MAC)
	if err != nil {
		return ""
	}

	return hardware.String()
}

// Watches reports whether arp-audit reports what, one of WatchIP, WatchMAC and WatchOffline.
func (h *Host) Watches(what string) bool {
	return len(h.Watch) == 0 || slices.Contains(h.Watch, what)
}

// Unseen is how long the host may go unseen before it is offline.
func (h *Host) Unseen() time.Duration {
	if h.OfflineAfter == 0 {
		return defaultOfflineAfter
	}

	return h.OfflineAfter
}

// Name is the description of the host with its address, or its address alone.
func (h *Host) Name() string {
	if h.Description == "" {
		return h.IP
	}

	return h.Description + " (" + h.IP + ")"
}

func (h *Host) validate() error {
	addr, err := netip.ParseAddr(h.IP)
	if err != nil || !addr.Is4() {
		return fmt.Errorf("%w: ip %q is not an IPv4 address", ErrInvalid, h.IP)
	}

	hardware, err := net.ParseMAC(h.MAC)
	if err != nil || len(hardware) != macLength {
		return fmt.Errorf("%w: mac %q is not a MAC address", ErrInvalid, h.MAC)
	}

	for _, what := range h.Watch {
		if !slices.Contains([]string{WatchIP, WatchMAC, WatchOffline}, what) {
			return fmt.Errorf("%w: watch %q is not ip, mac or offline", ErrInvalid, what)
		}
	}

	if h.OfflineAfter != 0 && (h.OfflineAfter < leastOfflineAfter || h.OfflineAfter > mostOfflineAfter) {
		return fmt.Errorf("%w: offline_after must be from %s to %s", ErrInvalid, leastOfflineAfter,
			mostOfflineAfter)
	}

	return nil
}

// validateHosts checks each host, and that no two have the same address: a MAC address may have several.
func (l *LAN) validateHosts() error {
	addresses := map[string]bool{}

	for index := range l.Hosts {
		host := &l.Hosts[index]

		err := host.validate()
		if err != nil {
			return fmt.Errorf("lan hosts %d: %w", index+1, err)
		}

		address := host.Addr().String()
		if addresses[address] {
			return fmt.Errorf("%w: lan hosts %d repeats the address %s", ErrInvalid, index+1, address)
		}

		addresses[address] = true
	}

	return nil
}
