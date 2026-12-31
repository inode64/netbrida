package network

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/backups"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/uniform"
)

// Kinds of findings of hardening-audit: a protection that is off.
const (
	kindNoDHCPSnooping  = "no-" + checkDHCPSnooping
	kindNoARPInspection = "no-" + checkARPInspection
	kindNoBPDUGuard     = "no-" + checkBPDUGuard
	kindNoStormControl  = "no-" + checkStormControl
	kindManagementOpen  = "management-open"
	kindManagementWide  = "management-wide"
)

func (f *functions) hardeningAuditSpec() *action.Spec {
	return spec("hardening-audit", "Check, without asking any switch, which protections the newest "+
		"configuration backup of each switch turns on, and report as warnings the ones that are off: DHCP "+
		"snooping or a DHCP server filter (no-dhcp-snooping), dynamic ARP inspection (no-arp-inspection), BPDU "+
		"guard (no-bpdu-guard), storm control (no-storm-control), and a limit on the addresses that manage the "+
		"switch (management-open) or one that lets in more than global.management (management-wide). It reads "+
		"the configurations of TP-Link, D-Link DGS-1510 and DGS-2000, and FS S3900 and IES3110 switches, and "+
		"only of the switches you have backup access to; a switch with no backup, or whose backup is not such "+
		"a configuration, as the binary one of a D-Link DGS-1210, is listed as not read. A protection on some "+
		"ports counts as on: the table tells on how many. Take the backups first with net backup.",
		f.hardeningAudit,
		slices.Concat(switchSelection(), []action.Param{
			param(paramChecks, action.Lines, false, "Protections to look for, one per line: "+
				strings.Join(hardeningChecks(), ", ")+" (default every one)."),
		}, reportParams(), []action.Param{warningsParam()})...,
	)
}

// protection is what a configuration tells of one protection.
type protection struct {
	// Ports counts the ports that turn it on, where the configuration sets it port by port.
	Ports int  `json:"ports,omitempty"`
	On    bool `json:"on"`
}

// hardenedSwitch is what hardening-audit read of one switch.
type hardenedSwitch struct {
	// Backup is when the configuration was saved.
	Backup time.Time `json:"backup,omitzero"`
	// Protections tells each protection looked for; it is empty when the configuration was not read.
	Protections map[string]protection `json:"protections"`
	Name        string                `json:"name"`
	File        string                `json:"file,omitempty"`
	// Language is the configuration language recognized, named as the family of switches that writes it.
	Language string `json:"language,omitempty"`
	// Unread tells why the configuration was not read.
	Unread string `json:"unread,omitempty"`
	// Allowed is what the switch lets manage it: addresses, prefixes and ranges.
	Allowed []string `json:"management_allowed"`
	// Ports counts the ports of the configuration, where it has a block for each.
	Ports int `json:"ports,omitempty"`
}

// hardeningReport is the JSON object of hardening-audit.
type hardeningReport struct {
	hardenedSwitches
	lanReport
}

// hardenedSwitches are the switches hardening-audit looked at.
type hardenedSwitches struct {
	Switches []hardenedSwitch `json:"switches"`
}

func (f *functions) hardeningAudit(ctx context.Context, req *action.Request) error {
	checks := req.Args.Lines(paramChecks)
	for _, check := range checks {
		if !slices.Contains(hardeningChecks(), check) {
			return fmt.Errorf("%w: check %q is not one of %s", action.ErrArguments, check,
				strings.Join(hardeningChecks(), ", "))
		}
	}

	if len(checks) == 0 {
		checks = hardeningChecks()
	}

	members, err := switchMembers(req)
	if err != nil {
		return err
	}

	switches, err := readConfigurations(req, members, checks)
	if err != nil {
		return err
	}

	notes := &noter{req: req, notes: []string{}}
	found, unread := hardeningFindings(switches, req.Config.Global.Management, notes)
	report := &hardeningReport{Switches: switches, lanReport: f.settle("hardening-audit", found, unread)}

	return report.finish(ctx, req, report, notes, func() error { return printHardened(req, switches, checks) }, "")
}

// readConfigurations reads the newest backup of each switch. The backups directory is only opened when some
// switch has a backup: opening creates it.
func readConfigurations(req *action.Request, members []member, checks []string) ([]hardenedSwitch, error) {
	switches := make([]hardenedSwitch, len(members))
	names := make([][]string, len(members))
	lookup := backups.NewLookup(req.Backups())
	backed := false

	for index, item := range members {
		result := &switches[index]
		*result = hardenedSwitch{
			Backup: time.Time{}, Protections: map[string]protection{}, Name: item.name, File: "", Language: "",
			Unread: "no backup", Allowed: []string{}, Ports: 0,
		}

		if !req.Allows(item.device, config.LevelBackup) {
			result.Unread = "no backup access"

			continue
		}

		var err error

		names[index], result.Backup, err = lookup(item.name)
		if err != nil {
			return nil, fmt.Errorf("hardening-audit: %w", err)
		}

		backed = backed || len(names[index]) > 0
	}

	if !backed {
		return switches, nil
	}

	files, err := backups.Open(req)
	if err != nil {
		return nil, fmt.Errorf("hardening-audit: %w", err)
	}

	defer files.Close() //nolint:errcheck // Read-only.

	for index := range switches {
		if len(names[index]) > 0 {
			switches[index].read(files, names[index], checks)
		}
	}

	return switches, nil
}

// read takes the protections out of the first file of a backup that is a configuration in a known language.
func (s *hardenedSwitch) read(files *backups.Store, names, checks []string) {
	s.Unread = "its backup is not a configuration in a language hardening-audit reads"

	for _, name := range names {
		data, err := files.Read(name)
		if err != nil {
			s.Unread = err.Error()

			continue
		}

		found, known := readPosture(string(data))
		if !known {
			continue
		}

		s.File, s.Language, s.Unread, s.Ports = name, found.language, "", found.ports
		s.Allowed = append(s.Allowed, found.allowed...)

		for _, check := range checks {
			s.Protections[check] = protection{Ports: found.onPorts[check], On: found.on(check)}
		}

		return
	}
}

// hardeningFindings are the protections that are off on the switches whose configuration was read, and the
// switches whose configuration was not.
func hardeningFindings(switches []hardenedSwitch, management []string, notes *noter) ([]finding, []string) {
	found := []finding{}
	unread := map[string][]string{}

	var missing []string

	for index := range switches {
		item := &switches[index]
		if item.Unread != "" {
			unread[item.Unread] = append(unread[item.Unread], item.Name)
			missing = append(missing, item.Name)

			continue
		}

		base := finding{
			At: time.Time{}, Severity: severityWarning, Kind: "", IP: "", MAC: "", Previous: "", Interface: "",
			Where: item.Name, Detail: "",
		}

		for _, check := range hardeningChecks() {
			state, asked := item.Protections[check]
			if asked && !state.On {
				base.Kind, base.Detail = off(check)
				found = append(found, base)
			}
		}

		if wide := beyond(item.Allowed, management); item.Protections[checkManagement].On && len(wide) > 0 {
			base.Kind = kindManagementWide
			base.Detail = "lets " + listed(wide) + " manage it, which global.management does not list"
			found = append(found, base)
		}
	}

	for _, reason := range slices.Sorted(maps.Keys(unread)) {
		notes.notef("not read, %s: %s", reason, listed(unread[reason]))
	}

	return found, missing
}

// off is the kind and the detail of the finding of a protection that is off.
func off(check string) (string, string) {
	switch check {
	case checkDHCPSnooping:
		return kindNoDHCPSnooping, "its configuration turns on neither DHCP snooping nor a DHCP server filter: " +
			"a host on any port may serve DHCP"
	case checkARPInspection:
		return kindNoARPInspection, "its configuration turns on no ARP inspection: a host on any port may " +
			"answer ARP for the address of another"
	case checkBPDUGuard:
		return kindNoBPDUGuard, "its configuration turns on BPDU guard on no port: a switch plugged into any " +
			"port may take the root of the spanning tree"
	case checkStormControl:
		return kindNoStormControl, "its configuration turns on storm control on no port: a loop or a faulty " +
			"host floods the whole VLAN"
	default:
		return kindManagementOpen, "its configuration does not limit the addresses that manage it: any host " +
			"reaches its web, console and SNMP agent"
	}
}

// beyond are the entries of allowed that let in more than the management addresses of the configuration:
// a prefix, a range, or an address it does not list. Without management addresses there is nothing to
// compare with.
func beyond(allowed, management []string) []string {
	if len(management) == 0 {
		return nil
	}

	listedAddrs := make([]netip.Addr, 0, len(management))

	for _, text := range management {
		addr, err := netip.ParseAddr(text)
		if err == nil {
			listedAddrs = append(listedAddrs, addr.Unmap())
		}
	}

	var wide []string

	for _, entry := range allowed {
		addr, err := netip.ParseAddr(entry)
		if err != nil || !slices.Contains(listedAddrs, addr.Unmap()) {
			wide = append(wide, entry)
		}
	}

	slices.Sort(wide)

	return slices.Compact(wide)
}

func hardenedHeading() []string { return []string{headSwitch, "BACKUP", "LANGUAGE"} }

// printHardened writes what each configuration turns on.
func printHardened(req *action.Request, switches []hardenedSwitch, checks []string) error {
	heading := make([]string, 0, len(checks)+len(hardenedHeading()))
	heading = append(heading, hardenedHeading()...)

	for _, check := range checks {
		heading = append(heading, strings.ToUpper(check))
	}

	rows := make([][]string, 0, 1+len(switches))
	rows = append(rows, heading)

	for index := range switches {
		item := &switches[index]

		backup := noValue
		if !item.Backup.IsZero() {
			backup = item.Backup.Format(time.DateOnly)
		}

		row := make([]string, 0, len(heading))
		row = append(row, item.Name, backup, cmp.Or(item.Language, noValue))

		for _, check := range checks {
			row = append(row, item.state(check))
		}

		rows = append(rows, row)
	}

	return uniform.PrintTable(req, rows)
}

// state is the cell of one protection: on, with the ports that turn it on or the addresses let in, or off.
func (s *hardenedSwitch) state(check string) string {
	state, read := s.Protections[check]

	switch {
	case !read:
		return noValue
	case !state.On:
		return "off"
	case check == checkManagement && len(s.Allowed) > 0:
		return "on: " + strings.Join(s.Allowed, " ")
	case state.Ports > 0 && s.Ports > 0:
		return "on: " + strconv.Itoa(state.Ports) + " of " + strconv.Itoa(s.Ports) + " ports"
	default:
		return "on"
	}
}
