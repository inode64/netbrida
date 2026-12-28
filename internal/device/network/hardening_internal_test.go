package network

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/switches"
)

// hardened and bare are TP-Link switches, wide a D-Link DGS-2000 that lets a network manage it, binary a
// D-Link DGS-1210, whose backup is no text, and absent a switch nobody took a backup of; ups is no switch.
const (
	hardened         = "hardened"
	bare             = "bare"
	hardeningManager = "192.0.2.250"
	hardeningConfig  = "global:\n  user: a\n  management: [" + hardeningManager + "]\n" +
		"devices:\n  " + hardened + ": {address: 192.0.2.10, type: switch}\n" +
		"  " + bare + ": {address: 192.0.2.11, type: switch}\n" +
		"  wide: {address: 192.0.2.12, type: switch}\n" +
		"  binary: {address: 192.0.2.13, type: switch}\n" +
		"  absent: {address: 192.0.2.14, type: switch}\n" +
		"  ups: {address: 192.0.2.20, type: ups}\n"
	tplinkHardened = "tplink-on.cfg"
	backupStamp    = "20260105-100000"
)

func fixture(t *testing.T, name string) string {
	t.Helper()

	//nolint:gosec // The tests name files of testdata.
	data, err := os.ReadFile(filepath.Join("testdata", "hardening", name))
	if err != nil {
		t.Fatal(err)
	}

	return string(data)
}

// backup saves text as a backup of the device taken at stamp.
func (a *audit) backup(device, stamp, suffix, text string) {
	a.t.Helper()

	err := os.WriteFile(filepath.Join(a.cfg.Global.Backups, device+"-"+stamp+suffix), []byte(text), 0o600)
	if err != nil {
		a.t.Fatal(err)
	}
}

func hardenedAudit(t *testing.T) *audit {
	t.Helper()

	audit := newAudit(t, hardeningConfig)
	audit.cfg.Global.Backups = t.TempDir()

	// TP-Link writes CRLF.
	audit.backup(hardened, backupStamp, ".cfg", strings.ReplaceAll(fixture(t, tplinkHardened), "\n", "\r\n"))
	// The older backup of bare turned every protection on.
	audit.backup(bare, "20260101-100000", ".cfg", fixture(t, tplinkHardened))
	audit.backup(bare, backupStamp, ".cfg", fixture(t, "tplink-off.cfg"))
	audit.backup("wide", backupStamp, ".cfg", fixture(t, "dgs2000-on.cfg"))
	audit.backup("binary", backupStamp, "-config_1.bin", "\x00\x01interface gigabit\x02")

	return audit
}

func (a *audit) hardeningReport(args map[string]any) hardeningReport {
	a.t.Helper()

	var report hardeningReport

	a.read("hardening-audit", args, &report)

	return report
}

// postureCase is what the configuration of a language with every protection on tells.
type postureCase struct {
	on             map[string]protection
	file, language string
	allowed        []string
	ports          int
}

func postureCases() []postureCase {
	whole, one, two := protection{Ports: 0, On: true}, protection{Ports: 1, On: true}, protection{Ports: 2, On: true}

	return []postureCase{
		{
			file: languageTPLink, language: languageTPLink, allowed: []string{hardeningManager}, ports: 3,
			on: map[string]protection{
				checkDHCPSnooping: two, checkARPInspection: whole, checkBPDUGuard: two, checkStormControl: two,
				checkManagement: whole,
			},
		},
		{
			file: "dgs1510", language: switches.DGS1510, allowed: nil, ports: 2,
			on: map[string]protection{
				checkDHCPSnooping: whole, checkARPInspection: whole, checkBPDUGuard: one, checkStormControl: one,
				checkManagement: whole,
			},
		},
		{
			file: "dgs2000", language: switches.DGS2000, allowed: []string{hardeningManager, "192.0.2.0/24"}, ports: 0,
			on: map[string]protection{
				checkDHCPSnooping: whole, checkARPInspection: whole, checkBPDUGuard: whole,
				checkStormControl: whole, checkManagement: whole,
			},
		},
		{
			file: "s3900", language: switches.FSS3900, allowed: nil, ports: 3,
			on: map[string]protection{
				checkDHCPSnooping: whole, checkARPInspection: whole, checkBPDUGuard: one, checkStormControl: one,
				checkManagement: whole,
			},
		},
		{
			file: "ies3110", language: switches.FSIES3110, ports: 2,
			allowed: []string{hardeningManager, "192.0.2.100-192.0.2.120"},
			on: map[string]protection{
				checkDHCPSnooping: whole, checkARPInspection: whole, checkBPDUGuard: one, checkStormControl: one,
				checkManagement: whole,
			},
		},
	}
}

func TestReadPostureReadsEachLanguage(t *testing.T) {
	t.Parallel()

	for _, test := range postureCases() {
		t.Run(test.file, func(t *testing.T) {
			t.Parallel()

			found, known := readPosture(fixture(t, test.file+"-on.cfg"))
			if !known || found.language != test.language || found.ports != test.ports ||
				!slices.Equal(found.allowed, test.allowed) {
				t.Fatalf("on = %v, %+v", known, found)
			}

			for check, want := range test.on {
				got := protection{Ports: found.onPorts[check], On: found.on(check)}
				if got != want {
					t.Errorf("%s = %+v, want %+v", check, got, want)
				}
			}
		})
	}
}

// The lines that turn a protection off, and those of other features, turn none on.
func TestReadPostureTakesNoProtectionFromItsNegation(t *testing.T) {
	t.Parallel()

	for _, test := range postureCases() {
		found, known := readPosture(fixture(t, test.file+"-off.cfg"))
		if !known || found.language != test.language {
			t.Fatalf("%s = %v, %+v", test.file, known, found)
		}

		for _, check := range hardeningChecks() {
			if found.on(check) {
				t.Errorf("%s: %s is on in the configuration without it", test.file, check)
			}
		}
	}

	found, known := readPosture("interface ethernet 1/0/1\n!\nline telnet\n no access-class management\n")
	if !known || found.on(checkManagement) {
		t.Errorf("configuration with only no access-class = %+v, %v; want management off", found, known)
	}

	_, known = readPosture("WebServer Error Report:\nNo such file\n")
	if known {
		t.Fatal("an error page is no configuration")
	}
}

func TestHardeningAuditReportsTheProtectionsThatAreOff(t *testing.T) {
	t.Parallel()

	report := hardenedAudit(t).hardeningReport(map[string]any{})

	names := make([]string, 0, len(report.Findings))
	for _, item := range report.Findings {
		names = append(names, item.Problem)
	}

	// hardened turns every protection on; the newest backup of bare turns none; wide lets a whole network in.
	if !slices.Equal(names, []string{
		"management-open|bare", "management-wide|wide", "no-arp-inspection|bare", "no-bpdu-guard|bare",
		"no-dhcp-snooping|bare", "no-storm-control|bare",
	}) || report.Warnings != 6 || report.Alerts != 0 || !slices.Equal(report.Unanswered, []string{"absent", "binary"}) {
		t.Fatalf("report = %+v", report)
	}

	if report.Findings[1].Detail != "lets 192.0.2.0/24 manage it, which global.management does not list" ||
		!slices.Equal(report.Notes, []string{
			"not read, its backup is not a configuration in a language hardening-audit reads: binary",
			"not read, no backup: absent",
		}) {
		t.Fatalf("report = %+v", report)
	}
}

func TestHardeningAuditTellsWhatItReadOfEachSwitch(t *testing.T) {
	t.Parallel()

	report := hardenedAudit(t).hardeningReport(map[string]any{})
	if len(report.Switches) != 5 {
		t.Fatalf("switches = %+v", report.Switches)
	}

	// The switches come by name.
	first, second := report.Switches[3], report.Switches[1]
	if first.Name != hardened || first.Language != languageTPLink || first.Ports != 3 ||
		first.File != hardened+"-"+backupStamp+".cfg" ||
		first.Protections[checkBPDUGuard] != (protection{Ports: 2, On: true}) ||
		!slices.Equal(first.Allowed, []string{hardeningManager}) || second.File != bare+"-"+backupStamp+".cfg" {
		t.Fatalf("switches = %+v", report.Switches)
	}
}

// cells is the line of the table of a switch, cell by cell.
func cells(output, name string) []string {
	for line := range strings.Lines(output) {
		if strings.HasPrefix(line, name+" ") {
			return strings.Split(strings.TrimSpace(line), "  ")
		}
	}

	return nil
}

func TestHardeningAuditPrintsATableAndFailsOnWarningsWhenAsked(t *testing.T) {
	t.Parallel()

	audit := hardenedAudit(t)

	output, err := audit.function("hardening-audit", map[string]any{
		paramDevices: []string{hardened, bare}, paramChecks: []string{checkBPDUGuard, checkManagement},
		paramStrict: true,
	})
	if err != nil || !strings.Contains(output, "LANGUAGE  BPDU-GUARD        MANAGEMENT\n") ||
		!slices.Equal(cells(output, hardened), []string{
			hardened, "2026-01-05", languageTPLink, "", "on: 2 of 3 ports", "on: " + hardeningManager,
		}) || !strings.Contains(output, "0 alerts, 2 warnings") || strings.Contains(output, "no-storm-control") {
		t.Fatalf("strict = %v\n%s", err, output)
	}

	_, err = audit.function("hardening-audit", map[string]any{paramStrict: true, paramWarnings: true})
	if !errors.Is(err, action.ErrFindings) {
		t.Fatalf("strict with warnings = %v", err)
	}

	_, err = audit.function("hardening-audit", map[string]any{paramChecks: []string{"port-security"}})
	if !errors.Is(err, action.ErrArguments) {
		t.Fatalf("unknown check = %v", err)
	}
}

func TestHardeningAuditReadsOnlyWithBackupAccess(t *testing.T) {
	t.Parallel()

	audit := hardenedAudit(t)

	output, err := invoke(t, nil, audit.functions().specs(), &action.Invocation{
		Config: audit.cfg, Out: nil, Progress: nil,
		Access:   func(*config.Device) config.Level { return config.LevelRead },
		Args:     testArgs(map[string]any{paramJSON: true, paramDevices: []string{bare}}),
		Device:   "",
		Function: "hardening-audit", Limit: config.LevelRead,
	})
	if err != nil {
		t.Fatalf("%v\n%s", err, output)
	}

	var report hardeningReport

	decode(t, output, &report)

	if len(report.Findings) != 0 || !slices.Equal(report.Unanswered, []string{bare}) ||
		!slices.Equal(report.Notes, []string{"not read, no backup access: " + bare}) {
		t.Fatalf("report = %+v", report)
	}
}

// The last address of a range may be 255.255.255.255, which is no mask there.
func TestHardeningReadsARangeUpToTheLastAddress(t *testing.T) {
	t.Parallel()

	for line, want := range map[string]string{
		"access management 1 1 192.0.2.250 to 255.255.255.255 all": "192.0.2.250-255.255.255.255",
		"access management 1 1 0.0.0.0 to 255.255.255.255 all":     "0.0.0.0-255.255.255.255",
		"access management 1 1 192.0.2.250 to 192.0.2.250 all":     "192.0.2.250",
	} {
		found, known := readPosture("interface GigabitEthernet 1/1\n!\naccess management\n" + line + "\n")
		if !known || found == nil {
			t.Fatalf("%s is not read", line)
		}

		if !slices.Equal(found.allowed, []string{want}) {
			t.Errorf("%s allows %q; want %s", line, found.allowed, want)
		}
	}
}
