package airos

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/passwd"
	"github.com/inode64/netbrida/internal/device/radio"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/secret"
)

const (
	testPassword = "Secret123"
	testSalt     = "fixtures"
	stateFile    = "system.cfg"
)

var errDown = errors.New("dial tcp: connection refused")

// testCfg is the shape of a system.cfg of airOS 8 with made-up values.
func testCfg(hash string) string {
	return "aaa.1.status=disabled\nnetconf.1.devname=eth0\nnetconf.1.ip=192.0.2.20\n" +
		"resolv.host.1.name=radio-test\nsnmp.community=fixture-community\nsnmp.status=enabled\n" +
		"users.1.name=admin\nusers.1.password=" + hash + "\nusers.1.status=enabled\nusers.status=enabled\n"
}

// fakeRadio answers as an airOS radio: it runs the scripts with the local sh on files of a temporary
// directory, with cfgmtd copying system.cfg to flash.cfg, and checks the password against its passwd file as
// dropbear does.
type fakeRadio struct {
	t        *testing.T
	booted   time.Time
	dir      string
	scripts  []string
	down     int
	reboots  int
	applies  int
	mu       sync.Mutex
	noReboot bool
}

func newFakeRadio(t *testing.T) *fakeRadio {
	t.Helper()

	hash := md5Crypt(testPassword, testSalt)
	fake := &fakeRadio{
		t: t, booted: time.Now().Add(-time.Hour), dir: t.TempDir(), scripts: nil, down: 0, reboots: 0,
		applies: 0, mu: sync.Mutex{}, noReboot: false,
	}

	writePrivate(t, fake.path(stateFile), testCfg(hash))
	writePrivate(t, fake.path("passwd"), "admin:"+hash+":0:0:Administrator:/etc/persistent:/bin/sh\n")

	return fake
}

func (f *fakeRadio) path(name string) string { return filepath.Join(f.dir, name) }

func (f *fakeRadio) read(name string) string {
	f.t.Helper()

	data, err := os.ReadFile(f.path(name))
	if errors.Is(err, os.ErrNotExist) {
		return ""
	}

	if err != nil {
		f.t.Fatal(err)
	}

	return string(data)
}

func (f *fakeRadio) ssh(ctx context.Context, password, command string, stdin io.Reader) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.down > 0 {
		f.down--
		if f.down == 0 {
			f.booted = time.Now()
		}

		return "", errDown
	}

	user, rest, _ := strings.Cut(f.read("passwd"), ":")
	hash, _, _ := strings.Cut(rest, ":")

	if user != "admin" || md5Crypt(password, strings.Split(hash, "$")[2]) != hash {
		return "", fmt.Errorf("%w: ssh: unable to authenticate", errRefused)
	}

	switch command {
	case uptimeCommand:
		return "uptime=456511.88\nhostname=radio-test\nversion=XC.v8.7.25\nboard.name=Rocket Prism 5AC\n", nil
	case backupCommand:
		return f.read(stateFile), nil
	case snmpCommand:
		return keyValues(f.read(stateFile))["snmp.status"] + "\nrunning\n", nil
	case clockCommand:
		return "2026-12-05T09:22:33Z\n+0100\nSat Dec  5 10:22:33 CET 2026\n", nil
	case uptimeProbe:
		return fmt.Sprintf("%.2f 100.00\n", time.Since(f.booted).Seconds()), nil
	case "true":
		return "", nil
	case linkCommand:
		return linkStatus, nil
	case "sh -s":
		script, err := io.ReadAll(stdin)
		if err != nil {
			return "", fmt.Errorf("read the script: %w", err)
		}

		return f.shell(ctx, string(script))
	default:
		return "", fmt.Errorf("%w: command %q", errUnexpected, command)
	}
}

// shell runs script with the local sh. The lines that reboot or restart services never run here: they
// become counters.
func (f *fakeRadio) shell(ctx context.Context, script string) (string, error) {
	f.scripts = append(f.scripts, script)

	// The lines become markers; the counters follow what the script reached.
	script = strings.Replace(script, rebootLine, "echo rebooting\n", 1)
	script = strings.Replace(script, applyLine, "echo applying\n", 1)

	if strings.Contains(script, "; reboot") || strings.Contains(script, "\nreboot") ||
		strings.Contains(script, "rc.softrestart") {
		return "", fmt.Errorf("%w: unknown reboot or restart in the script", errUnexpected)
	}

	script = strings.Replace(script, "f="+systemCfg+"\n", "f="+f.path(stateFile)+"\n"+
		"cfgmtd() { cp \"$f\" "+f.path("flash.cfg")+"; }\n", 1)
	script = strings.Replace(script, "p=/etc/passwd\n", "p="+f.path("passwd")+"\n", 1)

	if strings.Contains(script, systemCfg) || strings.Contains(script, "/etc/passwd") {
		return "", fmt.Errorf("%w: the script uses a path of the radio outside its variables", errUnexpected)
	}

	command := exec.CommandContext(ctx, "sh", "-s")
	command.Stdin = strings.NewReader(script)

	output, err := command.CombinedOutput()

	if err == nil && strings.HasSuffix(string(output), "rebooting\n") {
		f.reboots++

		if !f.noReboot {
			f.down = 2
		}
	}

	if err == nil && strings.HasSuffix(string(output), "applying\n") {
		f.applies++
	}

	return string(output), err
}

func writePrivate(t *testing.T, path, text string) {
	t.Helper()

	err := os.WriteFile(path, []byte(text), 0o600)
	if err != nil {
		t.Fatal(err)
	}
}

// testHost returns a host on the fake, its request and its output.
func testHost(t *testing.T, fake *fakeRadio, args map[string]any) (*host, *action.Request, *bytes.Buffer) {
	t.Helper()

	dir := t.TempDir()
	writePrivate(t, filepath.Join(dir, "current"), testPassword+"\n")

	path := filepath.Join(dir, "netbrida.yaml")
	writePrivate(t, path, "global:\n  user: admin\n  password_file: "+filepath.Join(dir, "current")+
		"\n  backups: "+filepath.Join(dir, "backups")+"\ndevices:\n  radio1:\n    address: 192.0.2.20\n"+
		"    type: radio\n")

	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}

	values := action.NewArgs()
	for name, value := range args {
		values.Set(name, value)
	}

	var out bytes.Buffer

	req := action.NewRequest(cfg, "radio1", cfg.Devices["radio1"], values, secret.NewMasker(&out))
	req.Family = families()[0]

	err = os.MkdirAll(req.Backups(), 0o700)
	if err != nil {
		t.Fatal(err)
	}

	return &host{
		req: req, ssh: fake.ssh, firstPause: time.Millisecond, retry: time.Millisecond, limit: time.Minute,
	}, req, &out
}

func output(t *testing.T, req *action.Request, out *bytes.Buffer) string {
	t.Helper()

	err := req.Masker.Flush()
	if err != nil {
		t.Fatal(err)
	}

	return out.String()
}

func TestMD5CryptMatchesOpenSSL(t *testing.T) {
	t.Parallel()

	// Made with openssl passwd -1 -salt SALT PLAIN.
	for _, vector := range []struct{ plain, salt, hash string }{
		{"correct horse", "3azHgidD", "$1$3azHgidD$hlvyrxaXnxskHFzybwldF1"},
		{"correct horse", "3azHgidDlonger", "$1$3azHgidD$hlvyrxaXnxskHFzybwldF1"},
		{"battery staple, longer than sixteen", "ABCDEFGH", "$1$ABCDEFGH$1TyjxpLFp4X0ApS51fk7w/"},
		{"x", "", "$1$$LP5.V3ajGqHDdXW6XwZQy."},
	} {
		if got := md5Crypt(vector.plain, vector.salt); got != vector.hash {
			t.Errorf("md5Crypt(%q, %q) = %q; want %q", vector.plain, vector.salt, got, vector.hash)
		}
	}
}

func TestUptimeShowsTheSystem(t *testing.T) {
	t.Parallel()

	device, req, out := testHost(t, newFakeRadio(t), nil)

	err := device.uptime(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	want := "name: radio-test\nmodel: Rocket Prism 5AC\nfirmware: XC.v8.7.25\nuptime: 5 days 6 hours 48 minutes\n"
	if got := output(t, req, out); got != want {
		t.Fatalf("uptime output:\n%s\nwant:\n%s", got, want)
	}

	if got := days(25*time.Hour + time.Minute); got != "1 day 1 hour 1 minute" {
		t.Fatalf("days = %q", got)
	}
}

func TestClockReadsUTCAndTheOffset(t *testing.T) {
	t.Parallel()

	device, req, out := testHost(t, newFakeRadio(t), nil)

	err := device.clock(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	got := output(t, req, out)
	for _, want := range []string{
		"device: 2026-12-05 10:22:33 +01:00\n", "shown:  Sat Dec  5 10:22:33 CET 2026\n", "drift:  device ",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("clock output = %q; want %q", got, want)
		}
	}

	// A BusyBox without %z: the instant still counts, the zone is not compared.
	reading, err := radioClock("2026-12-05T09:22:33Z\n%z\n")
	if err != nil || !reading.Time.Equal(time.Date(2026, 12, 5, 9, 22, 33, 0, time.UTC)) || reading.Note == "" {
		t.Fatalf("radioClock without offset = %+v, %v", reading, err)
	}

	_, err = radioClock("date: invalid option\n")
	if !errors.Is(err, errUnexpected) {
		t.Fatalf("radioClock of an error = %v; want errUnexpected", err)
	}
}

func TestParsePortsReadsStatesAndSkipsPseudoDevices(t *testing.T) {
	t.Parallel()

	// The shape of an airOS 8 radio, plus a port down and another disabled.
	ports := parsePorts("airview1|unknown|0x1043|1|\nath0|up|0x1143|1|\nbr0|unknown|0x1003|1|\n" +
		"eth0|up|0x1103|1|1000Mb/s\neth0.2|down|0x1003|0|Unknown!\neth1|down|0x1002||\ngre0|down|0x80||\n" +
		"lo|unknown|0x9|1|\nwifi1|unknown|0x1043|1|\nbroken line\n")

	want := []uniform.Port{
		{Connection: "", Name: "airview1", Status: uniform.StatusUp, Speed: "", Description: ""},
		{Connection: "", Name: "ath0", Status: uniform.StatusUp, Speed: "", Description: ""},
		{Connection: "", Name: "br0", Status: uniform.StatusUp, Speed: "", Description: ""},
		{Connection: "", Name: "eth0", Status: uniform.StatusUp, Speed: "1000Mb/s", Description: ""},
		{Connection: "", Name: "eth0.2", Status: uniform.StatusDown, Speed: "", Description: ""},
		{Connection: "", Name: "eth1", Status: uniform.StatusDisabled, Speed: "", Description: ""},
		{Connection: "", Name: "wifi1", Status: uniform.StatusUp, Speed: "", Description: ""},
	}
	if !slices.Equal(ports, want) {
		t.Fatalf("ports:\n%v\nwant:\n%v", ports, want)
	}
}

func TestBackupSavesSystemCfg(t *testing.T) {
	t.Parallel()

	fake := newFakeRadio(t)
	device, req, out := testHost(t, fake, nil)

	err := device.backup(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	saved, err := filepath.Glob(filepath.Join(req.Backups(), "radio1-*-system.cfg"))
	if err != nil || len(saved) != 1 {
		t.Fatalf("backups %v, %v", saved, err)
	}

	data, err := os.ReadFile(saved[0])
	if err != nil || string(data) != fake.read(stateFile) || !strings.Contains(output(t, req, out), saved[0]) {
		t.Fatalf("backup %q, %v", data, err)
	}

	writePrivate(t, fake.path(stateFile), "cat: can't open '/tmp/system.cfg'\n")

	err = device.backup(t.Context())
	if !errors.Is(err, errUnexpected) {
		t.Fatalf("backup of an error message: %v", err)
	}
}

func TestRestoreWritesSavesRebootsAndWaits(t *testing.T) {
	t.Parallel()

	fake := newFakeRadio(t)
	device, req, out := testHost(t, fake, map[string]any{uniform.ParamFile: "old.cfg"})
	before := fake.read(stateFile)
	restored := strings.Replace(before, "resolv.host.1.name=radio-test", "resolv.host.1.name=radio-old", 1)

	// Without the final newline, as an editor may leave it.
	writePrivate(t, filepath.Join(req.Backups(), "old.cfg"), strings.TrimSuffix(restored, "\n"))

	err := device.restore(t.Context())
	if err != nil {
		t.Fatalf("restore: %v\n%s", err, output(t, req, out))
	}

	text := output(t, req, out)
	if fake.read(stateFile) != restored || fake.read("flash.cfg") != restored ||
		fake.read(stateFile+".antes") != before || fake.read(stateFile+".new") != "" || fake.reboots != 1 ||
		!strings.Contains(text, "saved to flash rebooting") || !strings.Contains(text, "answers after") {
		t.Fatalf("restore left the radio with %q, flash %q, reboots %d, output %q", fake.read(stateFile),
			fake.read("flash.cfg"), fake.reboots, text)
	}

	writePrivate(t, filepath.Join(req.Backups(), "bad.cfg"), "<html>\n")
	device.req.Args.Set(uniform.ParamFile, "bad.cfg")

	err = device.restore(t.Context())
	if !errors.Is(err, action.ErrArguments) || len(fake.scripts) != 1 {
		t.Fatalf("restore of a file that is not a system.cfg: %v, scripts %d", err, len(fake.scripts))
	}
}

func TestRestoreScriptStopsOnAnIncompleteFile(t *testing.T) {
	t.Parallel()

	fake := newFakeRadio(t)
	before := fake.read(stateFile)
	script := strings.Replace(restoreScript([]byte("users.1.name=admin\n")), "-eq 19 ]", "-eq 20 ]", 1)

	output, err := fake.shell(t.Context(), script)
	if err == nil || !strings.Contains(output, "incomplete") || fake.read(stateFile) != before ||
		fake.read("flash.cfg") != "" {
		t.Fatalf("an incomplete file: %v, %q", err, output)
	}
}

func TestRebootWaitsForANewUptime(t *testing.T) {
	t.Parallel()

	fake := newFakeRadio(t)
	device, req, out := testHost(t, fake, nil)

	err := device.reboot(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	if fake.reboots != 1 || !strings.Contains(output(t, req, out), "radio1: answers after") {
		t.Fatalf("reboots %d", fake.reboots)
	}

	fake.noReboot = true
	fake.booted = time.Now().Add(-time.Hour)
	device, _, _ = testHost(t, fake, nil)
	device.limit = 5 * time.Millisecond

	err = device.reboot(t.Context())
	if err == nil || !errors.Is(err, errUnexpected) || !strings.Contains(err.Error(), "has not restarted") {
		t.Fatalf("a radio that does not reboot: %v", err)
	}
}

func TestSNMPShowsSetsAndLeavesTheFlashAloneWhenUnchanged(t *testing.T) {
	t.Parallel()

	fake := newFakeRadio(t)
	device, req, out := testHost(t, fake, nil)

	err := device.snmp(t.Context())
	if err != nil || output(t, req, out) != "radio1: snmp enabled (agent running)\n" {
		t.Fatalf("snmp show: %v", err)
	}

	device, req, out = testHost(t, fake, map[string]any{uniform.ParamState: uniform.StateDisable})

	err = device.snmp(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	text := output(t, req, out)
	if keyValues(fake.read("flash.cfg"))["snmp.status"] != "disabled" || fake.applies != 1 ||
		strings.Count(fake.read(stateFile), "snmp.status=") != 1 || !strings.Contains(text, "applying") {
		t.Fatalf("snmp disable: flash %q, applies %d, output %q", fake.read("flash.cfg"), fake.applies, text)
	}

	err = os.Remove(fake.path("flash.cfg"))
	if err != nil {
		t.Fatal(err)
	}

	device, req, out = testHost(t, fake, map[string]any{uniform.ParamState: uniform.StateDisable})

	err = device.snmp(t.Context())
	if err != nil || fake.read("flash.cfg") != "" || fake.applies != 1 ||
		!strings.Contains(output(t, req, out), "already disabled") {
		t.Fatalf("snmp disable again: %v", err)
	}
}

func TestPasswordChangesChecksAndSaves(t *testing.T) {
	t.Parallel()

	fake := newFakeRadio(t)
	next := filepath.Join(t.TempDir(), "next")
	device, req, out := testHost(t, fake, map[string]any{passwd.ParamFile: next})

	err := passwd.Change(t.Context(), req, &radioDevice{host: device})
	if err != nil {
		t.Fatalf("password: %v\n%s", err, output(t, req, out))
	}

	generated, err := os.ReadFile(next) //nolint:gosec // The test's own file.
	if err != nil {
		t.Fatal(err)
	}

	newPassword := strings.TrimSpace(string(generated))
	hash := keyValues(fake.read(stateFile))["users.1.password"]

	recorded, err := config.Load(req.Config.Path)
	if err != nil {
		t.Fatal(err)
	}

	entry, err := recorded.Device("radio1")
	if err != nil {
		t.Fatal(err)
	}

	text := output(t, req, out)
	if md5Crypt(newPassword, strings.Split(hash, "$")[2]) != hash || !strings.HasPrefix(hash, "$1$") ||
		!strings.Contains(fake.read("passwd"), "admin:"+hash+":0:0:") ||
		keyValues(fake.read("flash.cfg"))["users.1.password"] != hash ||
		entry.Credentials.PasswordFile != next || strings.Contains(text, newPassword) {
		t.Fatalf("radio hash %q, passwd %q, output %q", hash, fake.read("passwd"), text)
	}

	session := &radioSession{host: device, password: newPassword}

	err = session.Change(t.Context(), "nobody", newPassword, "Other123")
	if err == nil || !strings.Contains(err.Error(), "no user nobody in system.cfg") {
		t.Fatalf("Change for a user the radio lacks: %v", err)
	}

	err = session.Change(t.Context(), "admin'; reboot", newPassword, "Other123")
	if !errors.Is(err, action.ErrArguments) {
		t.Fatalf("Change for an unsafe user name: %v", err)
	}
}

func TestSpecsFormACatalogWithTheUniformFunctions(t *testing.T) {
	t.Parallel()

	catalog, err := action.NewCatalog([]action.Kind{radio.Kind()}, Specs())
	if err != nil || catalog == nil {
		t.Fatalf("catalog: %v", err)
	}

	names := make([]string, 0, len(Specs()))
	for _, spec := range Specs() {
		names = append(names, spec.Name)
	}

	for _, name := range []string{
		uniform.Uptime, uniform.SNMP, uniform.Backup, uniform.Restore, uniform.Reboot, "password",
	} {
		if !slices.Contains(names, name) {
			t.Errorf("no %s among %q", name, names)
		}
	}
}

// The flash that took no change must take it on the next run, not pass for already changed.
func TestSNMPIsSavedAgainAfterTheFlashFailed(t *testing.T) {
	t.Parallel()

	fake := newFakeRadio(t)

	// cfgmtd cannot replace a directory.
	err := os.MkdirAll(filepath.Join(fake.path("flash.cfg"), stateFile), 0o700)
	if err != nil {
		t.Fatal(err)
	}

	device, _, _ := testHost(t, fake, map[string]any{uniform.ParamState: uniform.StateDisable})

	err = device.snmp(t.Context())
	if err == nil || fake.applies != 0 {
		t.Fatalf("snmp with a flash that fails = %v, %d applies", err, fake.applies)
	}

	err = os.RemoveAll(fake.path("flash.cfg"))
	if err != nil {
		t.Fatal(err)
	}

	device, req, out := testHost(t, fake, map[string]any{uniform.ParamState: uniform.StateDisable})

	err = device.snmp(t.Context())
	if keyValues(fake.read("flash.cfg"))["snmp.status"] != "disabled" || fake.applies != 1 {
		t.Fatalf("snmp again = %v, output %q, flash %q", err, output(t, req, out), fake.read("flash.cfg"))
	}
}
