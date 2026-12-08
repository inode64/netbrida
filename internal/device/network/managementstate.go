package network

import (
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"time"

	"github.com/inode64/netbrida/internal/filelock"
)

// managementFile is the state of management-audit, apart from that of the LAN audits so neither changes the
// format of the other.
const (
	managementFile    = "management.json"
	managementVersion = 1
)

// managementState is what management-audit recorded: the SSH host key and the HTTPS certificate each device
// presented, and the changes of the last days.
type managementState struct {
	Updated time.Time     `json:"updated"`
	Keys    []recordedKey `json:"keys"`
	Changes []finding     `json:"changes"`
	Version int           `json:"version"`
}

// recordedKey is the SSH host key or the HTTPS certificate a device presented at an address: since when, and
// when it was last seen. Kind is kindSSHKey or kindCertificate.
type recordedKey struct {
	Since       time.Time `json:"since"`
	Seen        time.Time `json:"seen"`
	Device      string    `json:"device"`
	Address     string    `json:"address"`
	Kind        string    `json:"kind"`
	Fingerprint string    `json:"fingerprint"`
	// Detail is what it shows besides the fingerprint: the algorithm of a key, the names of a certificate.
	Detail string `json:"detail"`
}

// loadManagement reads the state of management-audit in dir: empty when there is none yet, and an error,
// never a fresh baseline, when the file is not one this version writes.
func loadManagement(dir string) (managementState, error) {
	state := managementState{
		Updated: time.Time{}, Keys: []recordedKey{}, Changes: []finding{}, Version: managementVersion,
	}

	var read managementState

	found, err := filelock.ReadJSON(filepath.Join(dir, managementFile), stateLimit, &read, true)
	if errors.Is(err, filelock.ErrNotJSON) || found && err == nil && read.Version != managementVersion {
		return state, fmt.Errorf("%w: %s in %s is not a state this netbrida writes; move it away to start a new "+
			"baseline", errState, managementFile, dir)
	}

	if err != nil || !found {
		return state, err
	}

	read.Keys = orEmpty(read.Keys)
	read.Changes = orEmpty(read.Changes)

	return read, nil
}

// record compares the keys and certificates the devices presented with those recorded: one seen before is
// kept, a first one is recorded, and another one is a change, kept as an alert, which takes its place. It
// returns the devices of which it recorded a first one.
func (s *managementState) record(devices []managedDevice, now time.Time) []string {
	var first []string

	for index := range devices {
		item := &devices[index]
		presented := [][3]string{
			{kindSSHKey, item.SSHKey, item.SSHType},
			{kindCertificate, item.Certificate, certificateDetail(item)},
		}

		for _, shown := range presented {
			if shown[1] == "" {
				continue
			}

			key := recordedKey{
				Since: now, Seen: now, Device: item.Name, Address: item.Address, Kind: shown[0], Fingerprint: shown[1],
				Detail: shown[2],
			}
			if s.compare(&key) && !slices.Contains(first, item.Name) {
				first = append(first, item.Name)
			}
		}
	}

	s.Updated = now
	s.Keys = slices.DeleteFunc(s.Keys, func(key recordedKey) bool { return now.Sub(key.Seen) > pairRetention })
	s.Changes = slices.DeleteFunc(s.Changes, func(item finding) bool { return now.Sub(item.At) > eventRetention })
	s.Changes = s.Changes[max(len(s.Changes)-mostEvents, 0):]

	if extra := len(s.Keys) - mostPairs; extra > 0 {
		s.Keys = slices.Delete(s.Keys, 0, extra)
	}

	return first
}

// compare records a key a device presented and tells whether it is the first of its kind at that address. A
// device whose address changed starts again: its keys may come from another device.
func (s *managementState) compare(key *recordedKey) bool {
	index := slices.IndexFunc(s.Keys, func(known recordedKey) bool {
		return known.Device == key.Device && known.Address == key.Address && known.Kind == key.Kind
	})
	if index < 0 {
		s.Keys = append(s.Keys, *key)

		return true
	}

	known := &s.Keys[index]
	if known.Fingerprint == key.Fingerprint {
		known.Seen, known.Detail = key.Seen, key.Detail

		return false
	}

	what := "SSH host key"
	if key.Kind == kindCertificate {
		what = "HTTPS certificate"
	}

	s.Changes = append(s.Changes, finding{
		At: key.Seen, Severity: severityAlert, Kind: key.Kind, IP: key.Address, MAC: "", Previous: known.Fingerprint,
		Interface: "", Where: key.Device,
		Detail: fmt.Sprintf("the %s recorded since %s (%s) is now %s (%s): a reset or replaced device, new "+
			"firmware or certificate, or a host in the middle", what, known.Since.Format(time.DateOnly), known.Detail,
			key.Fingerprint, key.Detail),
	})
	*known = *key

	return false
}

// recentChanges are the changes of the devices of the run within recent.
func (s *managementState) recentChanges(devices []managedDevice, now time.Time, recent time.Duration) []finding {
	found := []finding{}

	for _, item := range s.Changes {
		checked := slices.ContainsFunc(devices, func(device managedDevice) bool { return device.Name == item.Where })
		if checked && now.Sub(item.At) <= recent {
			found = append(found, item)
		}
	}

	return found
}

// certificateDetail names a certificate by its subject, its issuer when another and its expiry.
func certificateDetail(item *managedDevice) string {
	if item.Certificate == "" {
		return ""
	}

	detail := item.Subject
	if item.Issuer != item.Subject {
		detail += ", issued by " + item.Issuer
	}

	return detail + ", until " + item.Expires.Format(time.DateOnly)
}
