package dgs1510_test

import (
	"errors"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/device/switches"
	"github.com/inode64/netbrida/internal/device/switches/dgs1510"
	"github.com/inode64/netbrida/internal/device/switches/switchtest"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/transport/web"
)

// The commands that enter and leave the configuration mode.
const configure, end = "configure terminal", "end"

const startupConfig = "!DGS-1510-20 Configuration\nsnmp-server name core-1\nsnmp-server\nend\n"

var errClosed = errors.New("connection closed")

// The transcripts follow the layout of firmware 1.81.004, with names, addresses and serials replaced.
const copperPHY = "1000BASE-T"

//nolint:dupword // Duplex and Speed both read auto on a port without link, as on the switch.
const interfacesTranscript = `switch#terminal length 0
switch#show interfaces status

Port          Status        VLAN         Duplex  Speed          Type
------------- ------------- ------------ ------- -------------- -------------
eth1/0/1      connected     1            a-full  a-1000         1000BASE-T
eth1/0/2      not-connected 1            auto    auto           1000BASE-T
eth1/0/3      disabled      1            auto    auto           1000BASE-T
eth1/0/20     connected     1            a-full  a-10G          10GBASE-R

Total Entries: 4


switch#show interfaces description

 Interface              Status    Administrative  Description
 ---------------------  --------  --------------  ------------------------------
 eth1/0/1               up        enabled         Uplink to core
 eth1/0/2               down      enabled
 eth1/0/3               down      disabled        Spare
 eth1/0/20              up        enabled         Access point 2
 L2VLAN 1               up        enabled
 Interface vlan1        down      disabled

Total Entries:6


switch#logout
`

const uptimeTranscript = `switch#terminal length 0
switch#show version

System MAC Address: 00-00-5E-00-53-01

Unit ID    Module Name            Versions
-------  ------------------  ---------------------
   1      DGS-1510-20         H/W:A1
                              Bootloader:1.00.017
                              Runtime:1.81.004


switch#show unit

Unit         Model Descr                                       Model Name
----  ------------------------------------------------------  ------------------
 1     16P 10/100/1000M + 2P 100/1000M SFP + 2P 10G SFP+       DGS-1510-20

Unit         Serial-Number                Status        Up Time
----  ---------------------------------  ---------  -----------------
 1     XXXXXXXXXXXXX                      ok         3DT14H39M13S

switch#show snmp-server

SNMP Server  : Enabled
Name         : core-1
Location     : Rack 2
Contact      :
SNMP UDP Port    : 161

switch#logout
`

func TestPortsJoinBothTables(t *testing.T) {
	t.Parallel()

	want := []uniform.Port{
		{
			Connection:  copperPHY,
			Name:        "eth1/0/1",
			Status:      uniform.StatusUp,
			Speed:       "1000M",
			Description: "Uplink to core",
		},
		{Connection: copperPHY, Name: "eth1/0/2", Status: uniform.StatusDown, Speed: "", Description: ""},
		{Connection: copperPHY, Name: "eth1/0/3", Status: uniform.StatusDisabled, Speed: "", Description: "Spare"},
		{
			Connection:  "10GBASE-R",
			Name:        "eth1/0/20",
			Status:      uniform.StatusUp,
			Speed:       "10G",
			Description: "Access point 2",
		},
	}

	if got := dgs1510.Ports(interfacesTranscript); !slices.Equal(got, want) {
		t.Fatalf("Ports() = %q; want %q", got, want)
	}

	if got := dgs1510.Ports("switch#show interfaces status\nInvalid input detected at ^marker\n"); got != nil {
		t.Fatalf("Ports() of a failed command = %q; want none", got)
	}
}

func TestSystemReadsVersionUnitAndName(t *testing.T) {
	t.Parallel()

	want := uniform.System{
		Name: "core-1", Model: "DGS-1510-20", Serial: "", Firmware: "1.81.004", Uptime: "3d 14h 39m 13s",
	}
	if got := dgs1510.System(uptimeTranscript); got != want {
		t.Fatalf("System() = %+v; want %+v", got, want)
	}
}

func TestSNMPCommandsSaveAChange(t *testing.T) {
	t.Parallel()

	if got := dgs1510.SNMPCommands(uniform.StateShow); !slices.Equal(got, []string{"show snmp-server", logout}) {
		t.Fatalf("SNMPCommands(show) = %q", got)
	}

	for state, change := range map[string]string{
		uniform.StateEnable: "snmp-server", uniform.StateDisable: "no snmp-server",
	} {
		got := dgs1510.SNMPCommands(state)
		want := []string{
			configure, change, end, "copy running-config startup-config", "y", "", "",
			"show snmp-server", logout,
		}

		if !slices.Equal(got, want) {
			t.Fatalf("SNMPCommands(%s) = %q; want %q", state, got, want)
		}
	}

	transcript := "SNMP Server  : Enabled\nswitch#show snmp-server\n\nSNMP Server  : Disabled\nName : core-1\n"
	if got := dgs1510.SNMPState(transcript); got != "disabled" {
		t.Fatalf("SNMPState() = %q; want the last state, disabled", got)
	}

	if got := dgs1510.SNMPState("switch#logout\n"); got != "" {
		t.Fatalf("SNMPState() without the command = %q", got)
	}
}

// Each port leaves the configuration mode: after a port the switch refuses, the next description would go to the one
// before it.
func TestPortCommandsTakeEachPortForm(t *testing.T) {
	t.Parallel()

	got, err := dgs1510.PortCommands([]string{"eth1/0/16|Access point 2", "1/0/17 | Uplink to core", "5|"})
	if err != nil {
		t.Fatal(err)
	}

	want := []string{
		configure, "interface ethernet 1/0/16", "description Access point 2", end,
		configure, "interface ethernet 1/0/17", "description Uplink to core", end,
		configure, "interface ethernet 1/0/5", "no description", end,
		"copy running-config startup-config", "y", "", "", logout,
	}

	if !slices.Equal(got, want) {
		t.Fatalf("PortCommands() = %q; want %q", got, want)
	}

	for _, bad := range [][]string{nil, {"gi1|x"}, {"5|why?"}, {`5|say "hi"`}, {"5|tab\there"}, {"5|año"}} {
		_, err := dgs1510.PortCommands(bad)
		if !errors.Is(err, action.ErrArguments) {
			t.Fatalf("PortCommands(%q) error = %v; want ErrArguments", bad, err)
		}
	}
}

func TestAListingTheConsoleCutIsNotTheWholeSwitch(t *testing.T) {
	t.Parallel()

	const listing = " Interface              Status    Administrative  Description\n" +
		" ---------------------  --------  --------------  -----------\n" +
		" eth1/0/1               up        enabled         Printer\n"

	ports, err := dgs1510.Listed(listing, nil)
	if err != nil || len(ports) != 1 {
		t.Fatalf("Listed() = %v, %v", ports, err)
	}

	enabled, err := dgs1510.Enabled(listing, nil, "eth1/0/1")
	if err != nil || !enabled {
		t.Fatalf("Enabled() = %t, %v", enabled, err)
	}

	_, err = dgs1510.Listed(listing, errClosed)
	if !errors.Is(err, errClosed) {
		t.Errorf("Listed() of a cut listing = %v; want the error of the console", err)
	}

	// Port 20 is one of the switch, not a wrong argument.
	_, err = dgs1510.Enabled(listing, errClosed, "eth1/0/20")
	if !errors.Is(err, errClosed) {
		t.Errorf("Enabled() of a cut listing = %v; want the error of the console", err)
	}
}

func TestSavedNeedsDoneWithoutFailures(t *testing.T) {
	t.Parallel()

	done := "switch#copy running-config startup-config\nDestination filename startup-config? [y/n]: y\n\n" +
		"Saving all configurations to NV-RAM.......... Done.\n"

	err := dgs1510.Saved(done, nil)
	if err != nil {
		t.Fatalf("Saved() = %v", err)
	}

	err = dgs1510.Saved(done, errClosed)
	if err != nil {
		t.Fatalf("Saved() after the console closed at logout = %v; the transcript decides", err)
	}

	failed := "switch(config-if)#description x\n                 ^\nInvalid input detected at ^marker\n" + done

	err = dgs1510.Saved(failed, nil)
	if !errors.Is(err, switches.ErrUnexpected) {
		t.Fatalf("Saved() with a refused command = %v; want ErrUnexpected", err)
	}

	err = dgs1510.Saved("switch#", errClosed)
	if !errors.Is(err, errClosed) {
		t.Fatalf("Saved() without the save = %v; want the console error", err)
	}

	// The console echoes each command, description included: only its answers count.
	err = dgs1510.Saved("switch(config-if)#description Invalid VLAN, ERROR LED\n"+done, nil)
	if err != nil {
		t.Fatalf("Saved() with a description that reads as a failure = %v", err)
	}

	err = dgs1510.Saved("switch(config-if)#description Done\nswitch(config-if)#", errClosed)
	if !errors.Is(err, errClosed) {
		t.Fatalf("Saved() with a description but no save = %v; want the console error", err)
	}
}

var savedPath = regexp.MustCompile(`-> (\S+)`)

func TestBackupAndRestoreTheStartupConfiguration(t *testing.T) {
	t.Parallel()

	device := newFake()
	host := device.start(t)
	backups := t.TempDir()

	req, out := switchtest.Request(t, switches.DGS1510, host, backups, action.NewArgs())

	err := switchtest.Run(t, dgs1510.Specs(), req, uniform.Backup)
	if err != nil {
		t.Fatalf("backup error = %v; output %s", err, out)
	}

	form := device.form("/BinFile/config.cfg")
	if form.Get("hidunit_id") != "1" || form.Get("hidfile_type") != "2" || form.Get("hidoption_type") != "2" ||
		form.Get("hidfile_name") != "startup-config.cfg" || !form.Has("hidsrc_file") {
		t.Fatalf("backup form = %v", form)
	}

	found := savedPath.FindStringSubmatch(out.String())
	if len(found) < 2 || filepath.Dir(found[1]) != backups {
		t.Fatalf("backup output = %q; want the file in %s", out, backups)
	}

	args := action.NewArgs()
	args.Set(uniform.ParamFile, filepath.Base(found[1]))
	req, out = switchtest.Request(t, switches.DGS1510, host, backups, args)

	err = switchtest.Run(t, dgs1510.Specs(), req, uniform.Restore)
	if err != nil {
		t.Fatalf("restore error = %v; output %s", err, out)
	}

	device.checkRestore(t, filepath.Base(found[1]))

	if !strings.Contains(out.String(), "reboot to run them") || device.form("/form/Logout") == nil {
		t.Fatalf("restore output = %q, logout %v", out, device.form("/form/Logout"))
	}
}

// checkRestore verifies the restore form carried the file as name with the fields of a startup-config restore.
func (f *fake) checkRestore(t *testing.T, name string) {
	t.Helper()

	f.mu.Lock()
	defer f.mu.Unlock()

	if string(f.upload.data) != startupConfig || f.upload.name != name {
		t.Fatalf("restore sent %q as %q", f.upload.data, f.upload.name)
	}

	for field, want := range map[string]string{
		"hiddest_unitid": "1", "hiddest_filetype": "2", "hiddest_optiontype": "2", "hidreplace_option": "0",
		"radaddr_type": "0", "chkdest_startupcfg": "2", "txtsrc_file": "",
	} {
		if got, found := f.upload.fields[field]; !found || got != want {
			t.Fatalf("restore field %s = %q; want %q (form %v)", field, got, want, f.upload.fields)
		}
	}
}

func loginSession(t *testing.T, host string) *dgs1510.Session {
	t.Helper()

	session, err := dgs1510.Family().Login(t.Context(), web.New(host), "admin", "Secret123")
	if err != nil {
		t.Fatal(err)
	}

	browser, isDGS := session.(*dgs1510.Session)
	if !isDGS {
		t.Fatalf("Login() = %T", session)
	}

	return browser
}

func TestBackupRefusesAWebPage(t *testing.T) {
	t.Parallel()

	device := newFake()
	device.backupBody = "<HTML><body>User view not permitted</body></HTML>"
	host := device.start(t)

	_, err := loginSession(t, host).Backup(t.Context())
	if !errors.Is(err, switches.ErrUnexpected) {
		t.Fatalf("Backup() of a web page = %v; want ErrUnexpected", err)
	}
}

func TestRebootAsksWithoutSaving(t *testing.T) {
	t.Parallel()

	device := newFake()
	host := device.start(t)

	browser := loginSession(t, host)

	answer, err := browser.Reboot(t.Context())
	if err != nil || !strings.Contains(answer, "HTTP 200") {
		t.Fatalf("Reboot() = %q, %v", answer, err)
	}

	device.mu.Lock()
	device.rebootStatus = "2"
	device.mu.Unlock()

	_, err = browser.Reboot(t.Context())
	if !errors.Is(err, switches.ErrUnexpected) || !strings.Contains(err.Error(), "Reboot refused") {
		t.Fatalf("Reboot() refused = %v; want ErrUnexpected with the message", err)
	}

	device.mu.Lock()
	defer device.mu.Unlock()

	if !slices.Equal(device.saveFlags, []string{"0", "0"}) {
		t.Fatalf("save_flag = %q; want 0 each time", device.saveFlags)
	}
}

func TestRestoreRefusesAWebPage(t *testing.T) {
	t.Parallel()

	device := newFake()
	req, out := switchtest.Request(t, switches.DGS1510, device.start(t), t.TempDir(), action.NewArgs())

	err := switchtest.RestoreAWebPage(t, dgs1510.Specs(), req)
	if !errors.Is(err, action.ErrArguments) || len(device.upload.data) != 0 {
		t.Fatalf("restore of a web page = %v, sent %q; output %s", err, device.upload.data, out)
	}
}
