// Package leases reads bounded local ISC DHCP and dnsmasq databases without modifying them.
package leases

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

	"github.com/inode64/netbrida/internal/config"
)

// MaxFileSize bounds lease and saved address databases.
const MaxFileSize = 16 << 20

const macLength = 6

// Lease states used by address lookups.
const (
	Active     = "lease-active"
	Expired    = "lease-expired"
	Superseded = "lease-superseded"
)

// SourcePrefix starts the source of an address a DHCP database gives; the type of the database follows.
const SourcePrefix = "dhcp:"

// ErrInvalid marks a malformed or oversized address database.
var ErrInvalid = errors.New("invalid address database")

// Lease is one assignment, preserving its original hostname, state and transaction dates.
type Lease struct {
	LastSeen time.Time
	Started  time.Time
	Expires  time.Time
	IP       string
	MAC      string
	Hostname string
	Status   string
	Source   string
	Database string
}

// Source identifies a database included in a lookup.
type Source struct {
	Type   string `json:"type"`
	DB     string `json:"db"`
	Leases int    `json:"leases"`
}

// DefaultFiles lists conventional local DHCP database paths.
func DefaultFiles() []config.DHCP {
	return []config.DHCP{
		{Type: config.DHCPISC, DB: "/var/lib/dhcp/dhcpd.leases"},
		{Type: config.DHCPISC, DB: "/var/lib/dhcpd/dhcpd.leases"},
		{Type: config.DHCPISC, DB: "/var/db/dhcpd.leases"},
		{Type: config.DHCPDnsmasq, DB: "/var/lib/misc/dnsmasq.leases"},
		{Type: config.DHCPDnsmasq, DB: "/var/lib/dnsmasq/dnsmasq.leases"},
	}
}

// Read combines the selected databases, returning partial results and any read failures.
func Read(
	settings config.DHCP, defaults []config.DHCP, now time.Time,
) ([]Lease, []Source, error) {
	entries, sources := []Lease{}, []Source{}

	var problems []error
	if settings.Type == config.DHCPNone {
		return entries, sources, errors.Join(problems...)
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
			problems = append(problems, fmt.Errorf("DHCP %s: %w", file.DB, err))

			continue
		}

		for i := range leases {
			leases[i].Source, leases[i].Database = SourcePrefix+file.Type, file.DB
		}

		sources = append(sources, Source{Type: file.Type, DB: file.DB, Leases: len(leases)})
		entries = append(entries, leases...)
	}

	if len(sources) == 0 && settings.Type != "" && settings.Type != config.DHCPAuto {
		problems = append(problems, fmt.Errorf("%w: no readable %s DHCP database found", ErrInvalid, settings.Type))
	}

	return entries, sources, errors.Join(problems...)
}

func readLeaseSource(file config.DHCP, now time.Time) ([]Lease, error) {
	data, err := ReadFile(file.DB)
	if err != nil {
		return nil, err
	}

	return Parse(data, file.Type, now)
}

// ReadFile reads a regular address database with a bounded size.
// Check the file type before opening: an accidentally selected pipe must not hang an MCP request.
func ReadFile(path string) ([]byte, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("stat address database: %w", err)
	}

	if !info.Mode().IsRegular() || info.Size() > MaxFileSize {
		return nil, fmt.Errorf(
			"%w: address database must be a regular file of at most %d bytes",
			ErrInvalid,
			MaxFileSize,
		)
	}

	file, err := os.Open(path) //nolint:gosec // Operator-selected, bounded, read-only database.
	if err != nil {
		return nil, fmt.Errorf("open address database: %w", err)
	}

	defer func() { _ = file.Close() }() //nolint:errcheck // Read only.

	data, err := io.ReadAll(io.LimitReader(file, MaxFileSize+1))
	if err != nil {
		return nil, fmt.Errorf("read address database: %w", err)
	}

	if len(data) > MaxFileSize {
		return nil, fmt.Errorf("%w: address database exceeds %d bytes", ErrInvalid, MaxFileSize)
	}

	return data, nil
}

// Parse decodes a lease journal and marks superseded and expired assignments.
func Parse(data []byte, kind string, now time.Time) ([]Lease, error) {
	var (
		leases []Lease
		err    error
	)

	switch kind {
	case config.DHCPISC:
		leases, err = parseISCLeases(data)
	case config.DHCPDnsmasq:
		leases, err = parseDnsmasqLeases(data)
	default:
		return nil, fmt.Errorf("%w: unsupported DHCP format", ErrInvalid)
	}

	if err != nil {
		return nil, err
	}

	latest := map[string]int{}
	for index, entry := range leases {
		if old, ok := latest[entry.IP]; ok {
			leases[old].Status = Superseded
		}

		latest[entry.IP] = index
		if entry.Status == Active && !entry.Expires.IsZero() && !entry.Expires.After(now) {
			leases[index].Status = Expired
		}
	}

	return slices.DeleteFunc(leases, func(entry Lease) bool { return entry.MAC == "" }), nil
}

// SameHostname compares DHCP names without changing the spelling shown in reports.
func SameHostname(left, right string) bool {
	if left == "" || right == "" {
		return false
	}

	return strings.EqualFold(strings.TrimSuffix(left, "."), strings.TrimSuffix(right, "."))
}

// HostnameKey groups spellings of a name in the lookup cache and saved address history.
func HostnameKey(name string) string {
	return strings.ToLower(strings.TrimSuffix(name, "."))
}

// CanonicalPair normalizes an IP address and an optional Ethernet MAC address.
func CanonicalPair(ip, mac string) (string, string) {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return "", ""
	}

	hardware, err := net.ParseMAC(strings.TrimPrefix(mac, "01-"))
	if err != nil || len(hardware) != macLength || hardware[0]&1 != 0 || hardware.String() == "00:00:00:00:00:00" {
		return addr.Unmap().String(), ""
	}

	return addr.Unmap().String(), hardware.String()
}

func parseDnsmasqLeases(data []byte) ([]Lease, error) {
	entries := []Lease{}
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

		entries = append(entries, entry)
	}

	err := scanner.Err()
	if err != nil {
		return nil, fmt.Errorf("read dnsmasq leases: %w", err)
	}

	return entries, nil
}

func dnsmasqLease(fields []string) (Lease, error) {
	var entry Lease

	const fieldCount = 5
	if len(fields) != fieldCount {
		return entry, fmt.Errorf("%w: invalid dnsmasq lease fields", ErrInvalid)
	}

	expiry, err := strconv.ParseInt(fields[0], 10, 64)
	if err != nil || expiry < 0 {
		return entry, fmt.Errorf("%w: invalid dnsmasq expiry", ErrInvalid)
	}

	entry.IP, entry.MAC = CanonicalPair(fields[2], fields[1])
	if entry.IP == "" {
		return entry, fmt.Errorf("%w: invalid dnsmasq lease address", ErrInvalid)
	}

	entry.Status = Active
	if expiry > 0 {
		entry.Expires = time.Unix(expiry, 0).UTC()
	}

	if fields[3] != "*" {
		entry.Hostname = fields[3]
	}

	return entry, nil
}
