package network

import (
	"cmp"
	"encoding/json"
	jsonv2 "encoding/json/v2"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/filelock"
	"github.com/inode64/netbrida/internal/leases"
)

const resolveHistoryFile = "resolve.json"

type addressHistory struct {
	Entries []resolvedAddress `json:"entries"`
	Version int               `json:"version"`
}

type addressKey struct {
	addressMatch

	Database string
	Hostname string
}

func (entry resolvedAddress) historyKey() addressKey {
	// A renamed host can keep both its address and its MAC across lease renewals.
	return addressKey{
		addressMatch: entry.addressMatch, Database: entry.Database, Hostname: leases.HostnameKey(entry.Hostname),
	}
}

func addAddressHistory(
	dir string, entries []resolvedAddress, settings config.DHCP, notes *noter,
) []resolvedAddress {
	history, err := updateAddressHistory(dir, entries)
	if err != nil {
		notes.notef("address history: %v", err)
	}

	current := map[addressKey]bool{}
	for _, entry := range entries {
		current[entry.historyKey()] = true
	}

	for _, entry := range history {
		if !current[entry.historyKey()] && historySourceAllowed(entry, settings) {
			entry.Historical, entry.Latest, entry.Status = true, false, "history"
			entries = append(entries, entry)
		}
	}

	state, err := loadState(dir)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		notes.notef("LAN audit history: %v", err)
	}

	for _, pair := range state.Pairs {
		var entry resolvedAddress

		entry.IP, entry.MAC = leases.CanonicalPair(pair.IP, pair.MAC)
		if entry.IP == "" || entry.MAC == "" {
			continue
		}

		entry.Source, entry.Interface, entry.LastSeen = "lan-history", pair.Interface, pair.LastSeen
		entry.Status, entry.Historical = "history", true
		entries = append(entries, entry)
	}

	return entries
}

func rememberAddress(entry resolvedAddress) bool {
	ip, mac := leases.CanonicalPair(entry.IP, entry.MAC)
	if ip != entry.IP || mac != entry.MAC || mac == "" {
		return false
	}

	// SNMP history is not persisted: device ACLs and selectors may change between calls.
	return entry.Source == localARPSource || entry.Source == linuxNeighbor || entry.Source == linuxAddress ||
		strings.HasPrefix(entry.Source, leases.SourcePrefix)
}

func historySourceAllowed(entry resolvedAddress, settings config.DHCP) bool {
	if !rememberAddress(entry) {
		return false
	}

	if !strings.HasPrefix(entry.Source, leases.SourcePrefix) {
		return true
	}

	if settings.Type == config.DHCPNone || (settings.DB != "" && settings.DB != entry.Database) {
		return false
	}

	return settings.Type == "" || settings.Type == config.DHCPAuto || entry.Source == leases.SourcePrefix+settings.Type
}

func updateAddressHistory(dir string, entries []resolvedAddress) ([]resolvedAddress, error) {
	path := filepath.Join(dir, resolveHistoryFile)

	err := os.MkdirAll(dir, filelock.StateDirMode)
	if err != nil {
		return nil, fmt.Errorf("create address history directory: %w", err)
	}

	unlock, err := filelock.Dir(path)
	if err != nil {
		return nil, err
	}

	defer unlock()

	history, err := readAddressHistory(path)
	if err != nil {
		return nil, err
	}

	merged := mergeAddressHistory(history, entries)

	data, err := json.Marshal(addressHistory{Entries: merged, Version: stateVersion})
	if err != nil {
		return history, fmt.Errorf("encode address history: %w", err)
	}

	data = append(data, '\n')

	// What it reads back at most: a larger file would stop every later update.
	if len(data) > leases.MaxFileSize {
		return history, fmt.Errorf("%w: address history exceeds %d bytes", errState, leases.MaxFileSize)
	}

	return history, filelock.Replace(path, data)
}

func readAddressHistory(path string) ([]resolvedAddress, error) {
	data, err := leases.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}

	if err != nil {
		return nil, err
	}

	var history addressHistory

	err = jsonv2.Unmarshal(data, &history, json.DefaultOptionsV1(), jsonv2.RejectUnknownMembers(true))
	if err != nil || history.Version != stateVersion || len(history.Entries) > mostPairs {
		return nil, fmt.Errorf("%w: invalid %s; existing file preserved", errState, resolveHistoryFile)
	}

	for _, entry := range history.Entries {
		ip, mac := leases.CanonicalPair(entry.IP, entry.MAC)
		if ip == "" || mac == "" || ip != entry.IP || mac != entry.MAC {
			return nil, fmt.Errorf("%w: invalid address in %s; existing file preserved", errState, resolveHistoryFile)
		}
	}

	return history.Entries, nil
}

func mergeAddressHistory(history, entries []resolvedAddress) []resolvedAddress {
	byKey := make(map[addressKey]resolvedAddress, len(history)+len(entries))
	for _, batch := range [][]resolvedAddress{history, entries} {
		for _, entry := range batch {
			if !rememberAddress(entry) {
				continue
			}

			key := entry.historyKey()

			previous, exists := byKey[key]
			if !exists || entry.LastSeen.After(previous.LastSeen) ||
				(entry.LastSeen.Equal(previous.LastSeen) && entry.ObservedAt.After(previous.ObservedAt)) {
				byKey[key] = entry
			}
		}
	}

	merged := make([]resolvedAddress, 0, len(byKey))
	for _, entry := range byKey {
		merged = append(merged, entry)
	}

	slices.SortFunc(merged, func(a, b resolvedAddress) int {
		return cmp.Or(b.ObservedAt.Compare(a.ObservedAt), b.LastSeen.Compare(a.LastSeen),
			compareAddresses(a.addressMatch, b.addressMatch), strings.Compare(a.Database, b.Database),
			strings.Compare(a.Hostname, b.Hostname))
	})

	return merged[:min(len(merged), mostPairs)]
}
