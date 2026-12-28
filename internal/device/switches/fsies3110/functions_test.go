package fsies3110_test

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/switches"
	"github.com/inode64/netbrida/internal/device/switches/fsies3110"
	"github.com/inode64/netbrida/internal/device/uniform"
)

// Console answers in the format of the IES3110 CLI reference, with names and addresses of the documentation.
const (
	statusTranscript = `sw-test# terminal length 0
sw-test# show interface * status
Interface              Mode     Speed & Duplex  Flow Control  Max Frame  Excessive  Link
---------------------  -------  --------------  ------------  ---------  ---------  -------
GigabitEthernet 1/1    enabled  Auto            disabled      10056      Discard    1Gfdx
GigabitEthernet 1/2    enabled  Auto            disabled      10056      Discard    Down
GigabitEthernet 1/3    disabled Auto            disabled      10056      Discard    Down
2.5GigabitEthernet 1/1 enabled  Auto            disabled      10056      Discard    2.5Gfdx
sw-test# show running-config
Building configuration...
hostname sw-test
!
interface GigabitEthernet 1/1
 description Uplink
!
interface GigabitEthernet 1/2
 description Office printer
 switchport access vlan 3
!
interface GigabitEthernet 1/3
!
interface vlan 1
 ip address 192.0.2.10 255.255.255.0
!
end
sw-test# `
	versionTranscript = `sw-test# show version
MAC Address      : 00-00-5e-00-53-01
System Contact   :
System Name      : sw-test
System Location  :
System Time      : 2026-01-01T00:00:00+01:00
System Uptime    : 3d 22:56:08
Active Image
------------
Image            : managed
Version          : IES3110 v1.0
Date             : 2023-01-01T00:00:00+01:00
Alternate Image
---------------
Image            : managed.bk
Version          : IES3110 v0.9
Product          : IES3110-8TF
sw-test# `
	snmpTranscript = `sw-test# show snmp
SNMP Configuration
SNMP Mode                               : disabled
SNMP Version                            : 2c
sw-test# configure terminal
sw-test(config)# snmp-server
sw-test(config)# end
sw-test# copy running-config startup-config
Building configuration...
% Saving 1234 bytes to flash:startup-config
sw-test# show snmp
SNMP Configuration
SNMP Mode                               : enabled
SNMP Version                            : 2c
`
)

func TestPortListJoinsStatusAndDescriptions(t *testing.T) {
	t.Parallel()

	want := []uniform.Port{
		{Connection: "", Name: "GigabitEthernet 1/1", Status: uniform.StatusUp, Speed: "1Gfdx", Description: "Uplink"},
		{
			Connection:  "",
			Name:        "GigabitEthernet 1/2",
			Status:      uniform.StatusDown,
			Speed:       "",
			Description: "Office printer",
		},
		{Connection: "", Name: "GigabitEthernet 1/3", Status: uniform.StatusDisabled, Speed: "", Description: ""},
		{Connection: "", Name: "2.5GigabitEthernet 1/1", Status: uniform.StatusUp, Speed: "2.5Gfdx", Description: ""},
	}

	got, err := fsies3110.PortList(statusTranscript)
	if err != nil || !slices.Equal(got, want) {
		t.Fatalf("PortList() = %+v, %v", got, err)
	}
}

// Without the end of the running configuration, a port whose block did not arrive would pass for one without a
// description.
func TestPortListNeedsTheWholeRunningConfiguration(t *testing.T) {
	t.Parallel()

	cut, _, found := strings.Cut(statusTranscript, "interface GigabitEthernet 1/2\n description")
	if !found {
		t.Fatal("the transcript has no block to cut at")
	}

	list, err := fsies3110.PortList(cut)
	if !errors.Is(err, switches.ErrUnexpected) {
		t.Fatalf("PortList() of a configuration cut short = %+v, %v", list, err)
	}
}

func TestSystemTakesTheActiveImage(t *testing.T) {
	t.Parallel()

	want := uniform.System{
		Name: "sw-test", Model: "IES3110-8TF", Serial: "", Firmware: "IES3110 v1.0", Uptime: "3d 22:56:08",
	}

	got := fsies3110.System(versionTranscript)
	if got != want {
		t.Fatalf("System() = %+v", got)
	}
}

func TestSNMPCommandsAndMode(t *testing.T) {
	t.Parallel()

	mode, err := fsies3110.AgentMode(snmpTranscript)
	if err != nil || mode != "enabled" {
		t.Fatalf("AgentMode() = %q, %v; want the last show snmp", mode, err)
	}

	want := []string{"configure terminal", "no snmp-server", "end", "copy running-config startup-config", "show snmp"}
	if got := fsies3110.SNMPCommands(false); !slices.Equal(got, want) {
		t.Fatalf("SNMPCommands(false) = %q", got)
	}

	if got := fsies3110.SNMPCommands(true); got[1] != "snmp-server" {
		t.Fatalf("SNMPCommands(true) = %q", got)
	}

	err = fsies3110.ConsoleErrors(snmpTranscript)
	if err != nil {
		t.Fatalf("ConsoleErrors() of a save = %v; want none", err)
	}

	err = fsies3110.ConsoleErrors("sw-test(config)# snmp-server x\n% Invalid word detected at '^' marker.\n")
	if !errors.Is(err, switches.ErrUnexpected) {
		t.Fatalf("ConsoleErrors() of an invalid word = %v", err)
	}

	_, err = fsies3110.AgentMode("sw-test# show snmp\n")
	if !errors.Is(err, switches.ErrUnexpected) {
		t.Fatalf("AgentMode() without the mode error = %v", err)
	}
}

func TestPortCommandsSetAndRemoveDescriptions(t *testing.T) {
	t.Parallel()

	commands, wanted, err := fsies3110.PortCommands([]string{
		"GigabitEthernet 1/2| Office printer", "2.5GigabitEthernet 1/1|",
	})

	want := []string{
		"configure terminal", "interface GigabitEthernet 1/2", "description Office printer", "exit",
		"interface 2.5GigabitEthernet 1/1", "no description", "exit", "end", "copy running-config startup-config",
		"show running-config",
	}
	if err != nil || !slices.Equal(commands, want) || len(wanted) != 2 || wanted[0][1] != "Office printer" {
		t.Fatalf("PortCommands() = %q, %q, %v", commands, wanted, err)
	}

	for _, bad := range []string{"Gi 1/2|Uplink", "GigabitEthernet 1/2|Why?", "GigabitEthernet 1/2; reload cold|x"} {
		_, _, err = fsies3110.PortCommands([]string{bad})
		if !errors.Is(err, action.ErrArguments) {
			t.Fatalf("PortCommands(%q) error = %v; want ErrArguments", bad, err)
		}
	}
}

func runBackup(t *testing.T, catalog *action.Catalog, cfg *config.Config, limit config.Level) (string, error) {
	t.Helper()

	var out bytes.Buffer

	err := catalog.Run(t.Context(), &action.Invocation{
		Progress: nil, Access: nil, Config: cfg, Out: &out, Args: action.NewArgs(), Device: "sw1",
		Function: "backup", Limit: limit,
	})

	return out.String(), err
}

func TestBackupDownloadsTheStartupConfiguration(t *testing.T) {
	t.Parallel()

	device := newFake()
	host := device.start(t)
	dir := t.TempDir()

	for name, text := range map[string]string{"current": "Secret123\n", "netbrida.yaml": "global:\n  user: admin\n" +
		"  password_file: " + filepath.Join(dir, "current") + "\n  backups: " + filepath.Join(dir, "backups") +
		"\ndevices:\n  sw1:\n    address: " + host + "\n    type: switch\n    family: fs-ies3110\n"} {
		err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600)
		if err != nil {
			t.Fatal(err)
		}
	}

	cfg, err := config.Load(filepath.Join(dir, "netbrida.yaml"))
	if err != nil {
		t.Fatal(err)
	}

	set := switches.NewSet(fsies3110.Family())

	catalog, err := action.NewCatalog([]action.Kind{set.Kind()}, slices.Concat(set.Specs(), fsies3110.Specs()))
	if err != nil {
		t.Fatal(err)
	}

	// The configuration holds the passwords: reading the device is not enough to copy it.
	_, err = runBackup(t, catalog, cfg, config.LevelRead)
	if !errors.Is(err, action.ErrDenied) {
		t.Fatalf("backup with read access error = %v; want ErrDenied", err)
	}

	output, err := runBackup(t, catalog, cfg, config.LevelBackup)
	if err != nil {
		t.Fatalf("backup: %v\n%s", err, output)
	}

	files, err := filepath.Glob(filepath.Join(dir, "backups", "sw1-*-startup-config"))
	if err != nil || len(files) != 1 {
		t.Fatalf("backups %v, %v", files, err)
	}

	data, err := os.ReadFile(files[0])
	if err != nil || string(data) != runningConfig || device.form("/config/icfg_conf_download") == nil {
		t.Fatalf("backup %q, %v", data, err)
	}

	device.mu.Lock()
	device.startup = "hostname core\r\n"
	device.mu.Unlock()

	_, err = runBackup(t, catalog, cfg, config.LevelBackup)
	if !errors.Is(err, switches.ErrUnexpected) || !strings.Contains(err.Error(), "whole") {
		t.Fatalf("backup of a cut configuration error = %v", err)
	}
}

// Only a console that took the command may drop because the switch goes down.
func TestReloadErrorTellsAReloadThatWasNeverSent(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		err, want  error
		transcript string
	}{
		"taken":             {transcript: "switch# reload cold\n% Cold reload in progress\n", err: nil, want: nil},
		"dropped after it":  {transcript: "switch# reload cold\n", err: io.ErrUnexpectedEOF, want: nil},
		"no console":        {transcript: "", err: io.ErrUnexpectedEOF, want: io.ErrUnexpectedEOF},
		"dropped before it": {transcript: "Username: admin\n", err: io.ErrUnexpectedEOF, want: io.ErrUnexpectedEOF},
		"refused": {
			transcript: "switch# reload cold\n% Invalid word detected\n", err: io.ErrUnexpectedEOF,
			want: switches.ErrUnexpected,
		},
	} {
		err := fsies3110.ReloadError(test.transcript, test.err)
		if !errors.Is(err, test.want) {
			t.Errorf("%s: ReloadError() = %v; want %v", name, err, test.want)
		}
	}
}
