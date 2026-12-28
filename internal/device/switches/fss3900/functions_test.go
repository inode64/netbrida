package fss3900_test

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/switches"
	"github.com/inode64/netbrida/internal/device/switches/fss3900"
	"github.com/inode64/netbrida/internal/device/switches/switchtest"
	"github.com/inode64/netbrida/internal/device/uniform"
)

// Pages as an S3900-24F4S-R (2.2.0F) serves them, shortened to three ports, with names, addresses and the
// serial number replaced.
const (
	interfaceState = `<script>var intfname=new Array();
intfname[0]="g0/1";intfenable[0]="up";intfproto[0]="up";speed[0]="1000Mb/s";fullhalf[0]="Full";flow[0]="Off";` +
		`description[0]="Uplink    ";input[0]="0.0%,bits/sec";output[0]="0.0%,bits/sec";
intfname[1]="g0/2";intfenable[1]="up";intfproto[1]="down";speed[1]="";fullhalf[1]="";flow[1]="Off";` +
		`description[1]="Printer    ";input[1]="0.0%,bits/sec";output[1]="0.0%,bits/sec";
intfname[2]="tg0/25";intfenable[2]="down";intfproto[2]="down";speed[2]="";fullhalf[2]="";flow[2]="Off";` +
		`description[2]="";input[2]="0.0%,bits/sec";output[2]="0.0%,bits/sec";
macaddr[0]="0000.5e00.5301";</script>`
	systemState = `<script language="javascript">
var configName="Web Admin";var configVersion="19.1.493S";var bootStrapVersion="2.2.0F Build 159394";` +
		`var iosVersion="0.1.4";var deviceSerial="SN0000";var currentTime="2026-1-1 0:00:00";var runDays=29;` +
		`var runHrs=4;var runMins=3;var runSecs=31;var cpuUsage="11%";var memUsage="44%";` +
		`var devicetype="S3900-24F4S-R";var macaddr="0000.5e00.5301";</script>`
	nameConfig = "<SCRIPT language=\"javascript\">\nvar sysname=\"Switch\";\nsysname=\"sw-test\";\n</SCRIPT>"
	// showSNMP is the start of show snmp on the console.
	showSNMP = "sw-test#show snmp\n" + "snmp server is running\n2748910 SNMP packets input\n" +
		"  0 Bad SNMP version errors\n"
)

const (
	flagOn = "enable"
	// formLimit bounds the uploads the fake reads.
	formLimit = 1 << 20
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

// functions adds the pages and forms the functions use.
func (f *fake) functions(mux *http.ServeMux) {
	page := func(text func() string) http.HandlerFunc {
		return func(writer http.ResponseWriter, request *http.Request) {
			if !f.record(request) {
				writer.WriteHeader(http.StatusForbidden)

				return
			}

			_, _ = writer.Write([]byte(text())) //nolint:errcheck // Test server.
		}
	}

	mux.HandleFunc("/intfconfig.asp", page(f.portConfigPage))
	mux.HandleFunc("/goform/IntfConfig", page(f.changePortState))
	mux.HandleFunc("/intfstate.asp", page(func() string { return interfaceState }))
	mux.HandleFunc("/systemstate.asp", page(func() string { return systemState }))
	mux.HandleFunc("/nameconfig.asp", page(func() string { return nameConfig }))
	mux.HandleFunc("/description.asp", page(f.descriptionPage))
	mux.HandleFunc("/goform/Descriptionconfig", page(f.describe))
	mux.HandleFunc("/goform/BackupConfigFile", page(func() string {
		f.mu.Lock()
		defer f.mu.Unlock()

		return f.startup
	}))
	mux.HandleFunc("/goform/UpdateConfigFile", func(writer http.ResponseWriter, request *http.Request) {
		if !f.record(request) {
			writer.WriteHeader(http.StatusForbidden)

			return
		}

		f.keepUpload(request)
	})
	mux.HandleFunc("/goform/RebootDevice", page(func() string {
		f.mu.Lock()
		defer f.mu.Unlock()

		if f.reboot != nil {
			f.reboot()
		}

		return "Device is now rebooting..."
	}))
}

func (f *fake) descriptionPage() string {
	f.mu.Lock()
	defer f.mu.Unlock()

	names := []string{"g0/1", "g0/2", "tg0/25"}
	rows := make([]string, 0, len(names))

	for index, name := range names {
		rows = append(rows, fmt.Sprintf(`ifName[%d]=%q;deviceid[%d]="%d";description[%d]=%q;`, index, name,
			index, index+1, index, f.descriptions[index]))
	}

	return strings.Join(rows, "\n") + "\nportNumber=3;\n"
}

// describe applies the flagged descriptions, padded as the switch keeps them.
func (f *fake) describe() string {
	f.mu.Lock()
	defer f.mu.Unlock()

	form := f.forms["/goform/Descriptionconfig"]

	for index := range f.descriptions {
		number := strconv.Itoa(index + 1)
		if form.Get("flag"+number) == flagOn {
			f.descriptions[index] = form.Get("description"+number) + "    "
		}
	}

	return ""
}

func (f *fake) keepUpload(request *http.Request) {
	file, header, err := request.FormFile("attachfile")
	if err != nil {
		return
	}

	defer file.Close() //nolint:errcheck // Read-only.

	data, err := io.ReadAll(file)
	if err != nil {
		return
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	f.uploaded, f.uploadName = data, header.Filename
}

func writePrivate(t *testing.T, path, text string) {
	t.Helper()

	err := os.WriteFile(path, []byte(text), 0o600)
	if err != nil {
		t.Fatal(err)
	}
}

// setup writes a configuration with one S3900 at host and returns it with the catalog.
func setup(t *testing.T, host string) (*config.Config, *action.Catalog) {
	t.Helper()

	dir := t.TempDir()
	writePrivate(t, filepath.Join(dir, "current"), "Secret123\n")

	path := filepath.Join(dir, "netbrida.yaml")
	writePrivate(t, path, "global:\n  user: admin\n  password_file: "+filepath.Join(dir, "current")+
		"\n  backups: "+filepath.Join(dir, "backups")+"\ndevices:\n  sw1:\n    address: "+host+
		"\n    type: switch\n    family: fs-s3900\n")

	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}

	set := switches.NewSet(fss3900.Family())

	catalog, err := action.NewCatalog([]action.Kind{set.Kind()}, slices.Concat(set.Specs(), fss3900.Specs()))
	if err != nil {
		t.Fatal(err)
	}

	return cfg, catalog
}

func run(t *testing.T, cfg *config.Config, catalog *action.Catalog, function string, args action.Args) (string, error) {
	t.Helper()

	var out bytes.Buffer

	err := catalog.Run(t.Context(), &action.Invocation{
		Progress: nil, Access: nil, Config: cfg, Out: &out, Args: args, Device: "sw1", Function: function,
		Limit: config.LevelAdmin,
	})

	return out.String(), err
}

func contains(t *testing.T, output string, want ...string) {
	t.Helper()

	var got []string
	for line := range strings.Lines(output) {
		got = append(got, strings.Join(strings.Fields(line), " "))
	}

	for _, line := range want {
		if !slices.Contains(got, line) {
			t.Fatalf("output lacks %q:\n%s", line, output)
		}
	}
}

func TestInterfacesAndUptimeReadThePages(t *testing.T) {
	t.Parallel()

	cfg, catalog := setup(t, newFake("0").start(t))

	output, err := run(t, cfg, catalog, "interfaces", action.NewArgs())
	if err != nil {
		t.Fatalf("interfaces: %v\n%s", err, output)
	}

	contains(t, output, "PORT STATUS SPEED CONNECTION CRC IN-ERRORS IN-DISCARDS OUT-ERRORS OUT-DISCARDS DESCRIPTION",
		"g0/1 up 1000Mb/s Full - - - - - - Uplink", "g0/2 down - - - - - - - Printer",
		"tg0/25 disabled - - - - - - - -")

	output, err = run(t, cfg, catalog, "uptime", action.NewArgs())
	if err != nil {
		t.Fatalf("uptime: %v\n%s", err, output)
	}

	contains(t, output, "name: sw-test", "model: S3900-24F4S-R", "firmware: 2.2.0F Build 159394",
		"uptime: 29 days, 4 hours, 3 minutes, 31 seconds")
}

func TestPortsSendsTheChangedDescriptionsAndSaves(t *testing.T) {
	t.Parallel()

	device := newFake("0")
	device.saveOK = true
	cfg, catalog := setup(t, device.start(t))

	args := action.NewArgs()
	args.Set("descriptions", []string{"g0/2|", "TG0/25|Server room"})

	output, err := run(t, cfg, catalog, "ports", args)
	if err != nil {
		t.Fatalf("ports: %v\n%s", err, output)
	}

	fields(t, device.form("/goform/Descriptionconfig"), map[string]string{
		"portnum": "3", "deviceid1": "1", "flag1": "disable", "description2": "", "flag2": flagOn,
		"deviceid3": "3", "description3": "Server room", "flag3": flagOn,
	}, "description1")

	device.mu.Lock()
	saves := device.saves
	device.mu.Unlock()

	if saves != 1 || !strings.Contains(output, `sw1: tg0/25 "Server room"`) ||
		!strings.Contains(output, "configuration saved") {
		t.Fatalf("saves %d; output:\n%s", saves, output)
	}

	for _, bad := range []string{"g0/9|Spare", "g0/1|Why?", "g0/1|" + strings.Repeat("a", 129)} {
		args.Set("descriptions", []string{bad})

		_, err = run(t, cfg, catalog, "ports", args)
		if !errors.Is(err, action.ErrArguments) {
			t.Fatalf("ports %q error = %v; want ErrArguments", bad, err)
		}
	}
}

func TestBackupAndRestoreTheStartupConfiguration(t *testing.T) {
	t.Parallel()

	device := newFake("0")
	cfg, catalog := setup(t, device.start(t))

	output, err := run(t, cfg, catalog, "backup", action.NewArgs())
	if err != nil {
		t.Fatalf("backup: %v\n%s", err, output)
	}

	files, err := filepath.Glob(filepath.Join(cfg.Global.Backups, "sw1-*-startup-config"))
	if err != nil || len(files) != 1 {
		t.Fatalf("backups %v, %v; output:\n%s", files, err, output)
	}

	args := action.NewArgs()
	args.Set("file", filepath.Base(files[0]))

	output, err = run(t, cfg, catalog, "restore", args)
	if err != nil {
		t.Fatalf("restore: %v\n%s", err, output)
	}

	device.mu.Lock()
	uploaded, name := string(device.uploaded), device.uploadName
	device.mu.Unlock()

	if device.form("/goform/UpdateConfigFile").Get("file_name") != "startup-config" || name != "startup-config" ||
		uploaded != "!\nhostname sw-test\n!\nend\n" || !strings.Contains(output, "run reboot") {
		t.Fatalf("upload %q named %q; output:\n%s", uploaded, name, output)
	}

	device.mu.Lock()
	device.startup = "<html><form>login</form></html>"
	device.mu.Unlock()

	_, err = run(t, cfg, catalog, "backup", action.NewArgs())
	if !errors.Is(err, switches.ErrUnexpected) {
		t.Fatalf("backup of a web page error = %v; want ErrUnexpected", err)
	}
}

func TestRebootWaitsForTheWeb(t *testing.T) {
	t.Parallel()

	device := newFake("0")
	bounce := switchtest.NewBouncer(t, device.handler())
	device.reboot = func() { bounce.Reboot(t.Context()) }

	cfg, catalog := setup(t, bounce.Address)

	output, err := run(t, cfg, catalog, "reboot", action.NewArgs())
	if err != nil || device.form("/goform/RebootDevice").Get("Kerry") != "GC" ||
		!strings.Contains(output, "back after") {
		t.Fatalf("reboot = %q, %v", output, err)
	}
}

func TestSNMPOnlyShows(t *testing.T) {
	t.Parallel()

	cfg, catalog := setup(t, newFake("0").start(t))

	args := action.NewArgs()
	args.Set("state", "disable")

	_, err := run(t, cfg, catalog, "snmp", args)
	if !errors.Is(err, action.ErrUnsupported) {
		t.Fatalf("snmp disable error = %v; want ErrUnsupported", err)
	}

	running, text, err := fss3900.AgentState(showSNMP)
	if err != nil || !running || text != "snmp server is running" {
		t.Fatalf("AgentState() = %v, %q, %v", running, text, err)
	}

	_, _, err = fss3900.AgentState("sw-test>show snmp\nUnknown command\n")
	if !errors.Is(err, switches.ErrUnexpected) {
		t.Fatalf("AgentState() of a refused command error = %v", err)
	}
}

// show version also has the date the firmware was compiled: only the line of the current time is the clock,
// and without it there is no reading.
func TestClockLineIsTheCurrentTimeOfShowVersion(t *testing.T) {
	t.Parallel()

	const current = "sw-test uptime is 35:00:37:21, The current time: 2026-12-10 17:51:6"

	version := "sw-test#show version\r\nS3900-24F4S-R Software, Version 2.2.0F Build 159394\r\n" +
		"Compiled: 2026-7-9 16:40:19 by SYS, Image text-base: 0x80010000\r\n"

	line, err := fss3900.ClockLine(version + current + "\r\nsw-test#exit\r\n")
	if err != nil || strings.TrimSpace(line) != current {
		t.Fatalf("ClockLine() = %q, %v; want %q", line, err, current)
	}

	_, err = fss3900.ClockLine(version + "sw-test#exit\r\n")
	if !errors.Is(err, uniform.ErrNoClock) {
		t.Fatalf("ClockLine() without the current time error = %v; want ErrNoClock", err)
	}
}

// With its session ended the switch answers any page with the login.
func TestPortsOfAnEndedSession(t *testing.T) {
	t.Parallel()

	for name, ended := range map[string]int32{"from the start": 1, "when read back": 2} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			device := newFake("0")
			device.saveOK = true
			handler := device.handler()

			var pages atomic.Int32

			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				if request.URL.Path != "/description.asp" || pages.Add(1) < ended {
					handler.ServeHTTP(writer, request)

					return
				}

				_, err := io.WriteString(writer, `<form name="UsernamePassword" action="login.asp"></form>`)
				if err != nil {
					t.Error(err)
				}
			}))
			t.Cleanup(server.Close)

			cfg, catalog := setup(t, strings.TrimPrefix(server.URL, "http://"))
			args := action.NewArgs()
			args.Set("descriptions", []string{"g0/2|Printer 2"})

			output, err := run(t, cfg, catalog, "ports", args)
			if !errors.Is(err, switches.ErrUnexpected) || errors.Is(err, action.ErrArguments) || device.saves != 0 {
				t.Fatalf("ports = %v with %d saves; want ErrUnexpected and none\n%s", err, device.saves, output)
			}
		})
	}
}
