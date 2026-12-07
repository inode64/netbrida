package network

import (
	"bufio"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
)

const (
	paramDHCPType   = "dhcp_type"
	paramDHCPDB     = "dhcp_db"
	leaseActive     = "lease-active"
	leaseExpired    = "lease-expired"
	leaseSuperseded = "lease-superseded"
)

type dhcpSource struct {
	Type   string `json:"type"`
	DB     string `json:"db"`
	Leases int    `json:"leases"`
}

func resolveDHCPConfig(req *action.Request) (config.DHCP, error) {
	settings := req.Config.Global.DHCP
	if req.Args.Has(paramDHCPType) {
		settings.Type = req.Args.String(paramDHCPType)
		// A type override must not reinterpret a database configured for another format.
		if settings.Type != req.Config.Global.DHCP.Type {
			settings.DB = ""
		}
	}

	if req.Args.Has(paramDHCPDB) {
		settings.DB = req.Args.String(paramDHCPDB)
	}

	err := settings.Validate()
	if err != nil {
		return settings, fmt.Errorf("%w: %w", action.ErrArguments, err)
	}

	return settings, nil
}

func defaultLeaseFiles() []config.DHCP {
	return []config.DHCP{
		{Type: config.DHCPISC, DB: "/var/lib/dhcp/dhcpd.leases"},
		{Type: config.DHCPISC, DB: "/var/lib/dhcpd/dhcpd.leases"},
		{Type: config.DHCPISC, DB: "/var/db/dhcpd.leases"},
		{Type: config.DHCPDnsmasq, DB: "/var/lib/misc/dnsmasq.leases"},
		{Type: config.DHCPDnsmasq, DB: "/var/lib/dnsmasq/dnsmasq.leases"},
	}
}

func readDHCP(
	settings config.DHCP, defaults []config.DHCP, now time.Time, notes *noter,
) ([]resolvedAddress, []dhcpSource) {
	entries, sources := []resolvedAddress{}, []dhcpSource{}
	if settings.Type == config.DHCPNone {
		return entries, sources
	}

	files := defaults
	if settings.DB != "" {
		files = []config.DHCP{settings}
	}

	for _, file := range files {
		if settings.Type != "" && settings.Type != config.DHCPAuto && settings.Type != file.Type {
			continue
		}

		leases, err := readLeaseSource(file, now)
		if settings.DB == "" && errors.Is(err, fs.ErrNotExist) {
			continue
		}

		if err != nil {
			notes.notef("DHCP %s: %v", file.DB, err)

			continue
		}

		for i := range leases {
			leases[i].Source, leases[i].Database = "dhcp:"+file.Type, file.DB
		}

		sources = append(sources, dhcpSource{Type: file.Type, DB: file.DB, Leases: len(leases)})
		entries = append(entries, leases...)
	}

	if len(sources) == 0 && settings.Type != "" && settings.Type != config.DHCPAuto {
		notes.notef("no readable %s DHCP database found", settings.Type)
	}

	return entries, sources
}

func readLeaseSource(file config.DHCP, now time.Time) ([]resolvedAddress, error) {
	data, err := readAddressFile(file.DB)
	if err != nil {
		return nil, err
	}

	return parseLeases(data, file.Type, now)
}

// Check the file type before opening: an accidentally selected pipe must not hang an MCP request.
func readAddressFile(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("stat address database: %w", err)
	}

	if !info.Mode().IsRegular() || info.Size() > stateLimit {
		return nil, fmt.Errorf("%w: address database must be a regular file of at most %d bytes", errState, stateLimit)
	}

	file, err := os.Open(path) //nolint:gosec // Operator-selected, bounded, read-only database.
	if err != nil {
		return nil, fmt.Errorf("open address database: %w", err)
	}

	defer func() { _ = file.Close() }() //nolint:errcheck // Read only.

	data, err := io.ReadAll(io.LimitReader(file, stateLimit+1))
	if err != nil {
		return nil, fmt.Errorf("read address database: %w", err)
	}

	if len(data) > stateLimit {
		return nil, fmt.Errorf("%w: address database exceeds %d bytes", errState, stateLimit)
	}

	return data, nil
}

func parseLeases(data []byte, kind string, now time.Time) ([]resolvedAddress, error) {
	var (
		leases []resolvedAddress
		err    error
	)

	switch kind {
	case config.DHCPISC:
		leases, err = parseISCLeases(data)
	case config.DHCPDnsmasq:
		leases, err = parseDnsmasqLeases(data)
	default:
		return nil, fmt.Errorf("%w: unsupported DHCP format", action.ErrArguments)
	}

	if err != nil {
		return nil, err
	}

	latest := map[string]int{}
	for index, entry := range leases {
		if old, ok := latest[entry.IP]; ok {
			leases[old].Status = leaseSuperseded
		}

		latest[entry.IP] = index
		if entry.Status == leaseActive && !entry.Expires.IsZero() && !entry.Expires.After(now) {
			leases[index].Status = leaseExpired
		}
	}

	return slices.DeleteFunc(leases, func(entry resolvedAddress) bool { return entry.MAC == "" }), nil
}

func canonicalPair(ip, mac string) (string, string) {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return "", ""
	}

	hardware, err := net.ParseMAC(strings.TrimPrefix(mac, "01-"))
	if err != nil || len(hardware) != macOctets || hardware[0]&1 != 0 || hardware.String() == "00:00:00:00:00:00" {
		return addr.Unmap().String(), ""
	}

	return addr.Unmap().String(), hardware.String()
}

func parseDnsmasqLeases(data []byte) ([]resolvedAddress, error) {
	entries := []resolvedAddress{}
	scanner := bufio.NewScanner(strings.NewReader(string(data)))

	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) == 0 || strings.HasPrefix(fields[0], "#") || fields[0] == "duid" {
			continue
		}

		entry, err := dnsmasqLease(fields)
		if err != nil {
			return nil, err
		}

		if entry.IP != "" {
			entries = append(entries, entry)
		}
	}

	err := scanner.Err()
	if err != nil {
		return nil, fmt.Errorf("read dnsmasq leases: %w", err)
	}

	return entries, nil
}

func dnsmasqLease(fields []string) (resolvedAddress, error) {
	var entry resolvedAddress

	const fieldCount = 5
	if len(fields) != fieldCount {
		return entry, fmt.Errorf("%w: invalid dnsmasq lease fields", errState)
	}

	expiry, err := strconv.ParseInt(fields[0], 10, 64)
	if err != nil || expiry < 0 {
		return entry, fmt.Errorf("%w: invalid dnsmasq expiry", errState)
	}

	entry.IP, entry.MAC = canonicalPair(fields[2], fields[1])

	entry.Status = leaseActive
	if expiry > 0 {
		entry.Expires = time.Unix(expiry, 0).UTC()
	}

	if fields[3] != "*" {
		entry.Hostname = fields[3]
	}

	return entry, nil
}
