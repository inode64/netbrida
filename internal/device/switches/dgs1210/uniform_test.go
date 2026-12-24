package dgs1210_test

import (
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/device/switches"
	"github.com/inode64/netbrida/internal/device/switches/switchtest"
)

// Data scripts as a DGS-1210-20 (F2, 6.33.004) serves them, shortened to four ports, with the name, addresses
// and serial number replaced.
const (
	portSettingScript = "var Port_Setting = [\n    ['1','0','5','1','0','1','2'],\n['2','8','5','1','0','1','2']," +
		"\n['3','8','6','1','0','1','2'],\n['4','1','5','1','0','1','2']\n];\nvar PORT_CAPABILITY_ADVERTISE_show = " +
		"'1';\nvar combo_port = [17, 4];\n"
	portDescriptionScript = "var Port_Number = ['01', '02', '03', '04'];\nvar Port_Description = [['01','Uplink']," +
		" ['02',''], ['03',''], ['04','Office&nbsp;printer']];\n"
	deviceScript = "var Sys_Utility_show = 1;\nvar Switch_Status = ['DGS-1210-20', '6.33.004', 'NO Support', " +
		"'00-00-5E-00-53-01', ['5','days','12','hours','57','mins','59','seconds'], 'F2'];\n" +
		"var Serial_Number =[1,'SN0000000000'];\nvar Boot_Version =[1,'1.02.001'];\n"
	systemScript = "var SysIPInfo_Setting = ['0','192.0.2.10','255.255.255.0','192.0.2.1','0','System','default'];" +
		"\nvar SysInfo_Setting = [3,30,'sw-test','Lab', 5];\nvar DualConfig = 1;\n"
	trapScript = "var SNMP_Trap_Setting = ['0','1','1','1','1','0','2','2','2'];\nvar PoE_Enable = '2';\n" +
		"var LBD_Trap_Enable = ['1','1'];\n"
)

// fields checks form: each field of want with its value, and none of absent.
func fields(t *testing.T, form url.Values, want map[string]string, absent ...string) {
	t.Helper()

	for name, value := range want {
		if !form.Has(name) || form.Get(name) != value {
			t.Fatalf("field %s = %q, want %q; form %v", name, form.Get(name), value, form)
		}
	}

	for _, name := range absent {
		if form.Has(name) {
			t.Fatalf("field %s sent; form %v", name, form)
		}
	}
}

// lines returns the output lines with their fields joined by one space.
func lines(output string) []string {
	var result []string
	for line := range strings.Lines(output) {
		result = append(result, strings.Join(strings.Fields(line), " "))
	}

	return result
}

func contains(t *testing.T, output string, want ...string) {
	t.Helper()

	got := lines(output)

	for _, line := range want {
		found := false

		for _, have := range got {
			found = found || have == line
		}

		if !found {
			t.Fatalf("output lacks %q:\n%s", line, output)
		}
	}
}

func TestInterfacesAndUptimeReadTheDataScripts(t *testing.T) {
	t.Parallel()

	_, server := newFakeSwitch(t, "Current1")
	cfg, catalog := setup(t, hostOf(server))

	output, err := run(t, cfg, catalog, "interfaces", action.NewArgs())
	if err != nil {
		t.Fatalf("interfaces: %v\n%s", err, output)
	}

	contains(t, output, "PORT STATUS SPEED CONNECTION CRC IN-ERRORS IN-DISCARDS OUT-ERRORS OUT-DISCARDS DESCRIPTION",
		"1 up 1000M Full copper - - - - - Uplink", "2 down - copper - - - - - -",
		"3 disabled - copper - - - - - -", "4 up 100M Full copper - - - - - Office printer")

	output, err = run(t, cfg, catalog, "uptime", action.NewArgs())
	if err != nil {
		t.Fatalf("uptime: %v\n%s", err, output)
	}

	contains(t, output, "name: sw-test", "model: DGS-1210-20", "serial: SN0000000000", "firmware: 6.33.004",
		"uptime: 5 days, 12 hours, 57 mins, 59 seconds")
}

func TestSNMPPostsTheGlobalStateFormAndSaves(t *testing.T) {
	t.Parallel()

	fake, server := newFakeSwitch(t, "Current1")
	cfg, catalog := setup(t, hostOf(server))

	args := action.NewArgs()
	args.Set("state", "disable")

	output, err := run(t, cfg, catalog, "snmp", args)
	if err != nil || !strings.Contains(output, "sw1: SNMP disabled") {
		t.Fatalf("snmp disable = %q, %v", output, err)
	}

	forms := fake.posted("/iss/specific/SNMP_Trap.js")
	if len(forms) != 1 {
		t.Fatalf("disable forms = %v", forms)
	}

	fields(t, forms[0], map[string]string{"enabled_flag": "0", "trapApply": "Apply", "post_url": "cgi_snmp_trap."},
		"C2", "C3")

	args.Set("state", "enable")

	output, err = run(t, cfg, catalog, "snmp", args)
	if err != nil || !strings.Contains(output, "sw1: SNMP enabled") {
		t.Fatalf("snmp enable = %q, %v", output, err)
	}

	// The trap boxes as SNMP_Trap.js ticks them; no PoE boxes on this model, D3 for loopback detection.
	fields(t, fake.posted("/iss/specific/SNMP_Trap.js")[1],
		map[string]string{"enabled_flag": "1", "C2": "on", "C3": "", "C5": "on", "D3": "on"}, "C1", "C6", "C7")

	_, saves, _ := fake.state()

	// Asking for the state it has changes nothing.
	output, err = run(t, cfg, catalog, "snmp", args)

	_, savesAfter, _ := fake.state()
	if err != nil || !strings.Contains(output, "SNMP enabled") || saves != 2 || savesAfter != 2 ||
		len(fake.posted("/iss/specific/SNMP_Trap.js")) != 2 {
		t.Fatalf("snmp enable again = %q, %v; saves %d then %d", output, err, saves, savesAfter)
	}
}

func TestPortsTakesTheNamesOfInterfaces(t *testing.T) {
	t.Parallel()

	fake, server := newFakeSwitch(t, "Current1")
	cfg, catalog := setup(t, hostOf(server))

	args := action.NewArgs()
	args.Set("descriptions", []string{"4| Office printer ", "02|"})

	output, err := run(t, cfg, catalog, "ports", args)
	if err != nil {
		t.Fatalf("ports: %v\n%s", err, output)
	}

	forms := fake.posted("/iss/specific/PortDescSetting.js")

	_, saves, _ := fake.state()
	if len(forms) != 2 || saves != 1 {
		t.Fatalf("forms %v, saves %d", forms, saves)
	}

	fields(t, forms[0], map[string]string{fieldPortFrom: "4", fieldPortTo: "4", "port_description": "Office printer"})
	fields(t, forms[1], map[string]string{fieldPortFrom: "2", fieldPortTo: "2", "port_description": ""})

	for _, bad := range []string{"x|Uplink", "1|" + strings.Repeat("a", 33), "1|caf\u00e9", "1"} {
		args.Set("descriptions", []string{bad})

		_, err = run(t, cfg, catalog, "ports", args)
		if !errors.Is(err, action.ErrArguments) {
			t.Fatalf("ports %q error = %v; want ErrArguments", bad, err)
		}
	}
}

func TestRestoreLoadsTheBootConfigurationAndWaitsForTheReboot(t *testing.T) {
	t.Parallel()

	fake := newFake(t, "Current1")
	fake.bootConfig = "2"
	bounce := switchtest.NewBouncer(t, http.HandlerFunc(fake.serve))
	fake.reboot = func() { bounce.Reboot(t.Context()) }

	cfg, catalog := setup(t, bounce.Address)
	saved := []byte("config text\n")

	err := os.MkdirAll(cfg.Global.Backups, 0o700)
	if err == nil {
		err = os.WriteFile(filepath.Join(cfg.Global.Backups, "sw1-config_2.bin"), saved, 0o600)
	}

	if err != nil {
		t.Fatal(err)
	}

	args := action.NewArgs()
	args.Set("file", "sw1-config_2.bin")

	output, err := run(t, cfg, catalog, "restore", args)
	if err != nil {
		t.Fatalf("restore: %v\n%s", err, output)
	}

	forms := fake.posted("/iss/Backup.htm")
	if len(forms) != 1 {
		t.Fatalf("restore forms = %v", forms)
	}

	fields(t, forms[0], map[string]string{
		"Gambit": formGambit, "FormName": "restore", "HttpUpgradeID": "2", "HttpconfigID": "2", "aa": "1",
	})

	fake.mu.Lock()
	restored := string(fake.restored)
	fake.mu.Unlock()

	if restored != string(saved) || !strings.Contains(output, "into config_id 2") ||
		!strings.Contains(output, "back after") || !strings.Contains(output, "now:") {
		t.Fatalf("restored %q; output:\n%s", restored, output)
	}

	err = os.WriteFile(filepath.Join(cfg.Global.Backups, "page.bin"), []byte("<html>login</html>"), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	args.Set("file", "page.bin")

	_, err = run(t, cfg, catalog, "restore", args)
	if !errors.Is(err, action.ErrArguments) {
		t.Fatalf("restore of a web page error = %v; want ErrArguments", err)
	}
}

// A switch whose image table names no boot configuration, as the page of a session it dropped does, is not
// backed up: neither configuration is known to be the one it boots with, so the failure of both must show.
func TestBackupNeedsTheBootConfiguration(t *testing.T) {
	t.Parallel()

	fake, server := newFakeSwitch(t, "Current1")
	fake.bootConfig = ""
	cfg, catalog := setup(t, hostOf(server))

	output, err := run(t, cfg, catalog, "backup", action.NewArgs())
	if !errors.Is(err, switches.ErrUnexpected) || !strings.Contains(err.Error(), "Boot_Up_Config") {
		t.Fatalf("backup without Boot_Up_Config error = %v; want ErrUnexpected\n%s", err, output)
	}
}

// The form answers HTTP 200 whether the switch takes the description or not.
func TestPortsTellsTheDescriptionsNotTaken(t *testing.T) {
	t.Parallel()

	_, server := newFakeSwitch(t, "Current1")
	cfg, catalog := setup(t, hostOf(server))

	args := action.NewArgs()
	args.Set("descriptions", []string{"1|Uplink", "2|New text", "99|"})

	output, err := run(t, cfg, catalog, "ports", args)
	if err == nil || !errors.Is(err, switches.ErrUnexpected) || !strings.HasSuffix(err.Error(), "to port 2, 99") {
		t.Fatalf("ports = %v; output:\n%s", err, output)
	}
}

// Without the image table nothing tells the free image from the one in use, which must not be written.
func TestFirmwareNeedsTheImageTable(t *testing.T) {
	t.Parallel()

	fake := newFake(t, "Current1")
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path == "/iss/specific/Multi_Image.js" {
			writer.WriteHeader(http.StatusServiceUnavailable)

			return
		}

		fake.serve(writer, request)
	}))
	t.Cleanup(server.Close)

	cfg, catalog := setup(t, hostOf(server))
	image := filepath.Join(t.TempDir(), "image.hex")

	err := os.WriteFile(image, []byte("firmware"), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	args := action.NewArgs()
	args.Set(switches.ParamImage, image)
	args.Set(switches.ParamVersion, "6.34.001")

	output, err := run(t, cfg, catalog, "firmware", args)
	if forms := fake.posted("/iss/Firmware_Upgrade.htm"); !errors.Is(err, switches.ErrUnexpected) || len(forms) != 0 {
		t.Fatalf("firmware = %v after %d uploads; output:\n%s", err, len(forms), output)
	}
}
