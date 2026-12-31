package apcnmc

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/inode64/netbrida/internal/backups"
	"github.com/inode64/netbrida/internal/device/uniform"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/passwd"
	"github.com/inode64/netbrida/internal/device/ups"
	"github.com/inode64/netbrida/internal/secret"
	"github.com/inode64/netbrida/internal/transport/telnet"
)

const (
	testPassword  = "Secret123"
	testCommunity = "fixture-ro"
	codeDenied    = "E104"
)

var errDown = errors.New("dial tcp: connection refused")

// Pages of a card, as an NMC2 with AOS 7.2.2 prints them, with the identifying values replaced.
const (
	systemPage = "E000: Success\nHost Name Sync: Disabled\nName: \t\tups-test\nContact: \tUnknown\n" +
		"Location: \tRack 1\nMessage: \t\nDateTime: \t01/02/2026:10:00:00\nUser: \t\tapc\n" +
		"Up Time: \t5 Days 11 Hours 1 Minute\nStat: \t\tP+ N+ A+\nBootmon: \tbootmon:v1.0.9\n" +
		"AOS: \t\taos:v7.2.2\nApp: \t\tsumx:v7.2.2\n"
	aboutPage = "E000: Success\nHardware Factory\n---------------\nModel Number: \t\tAP9537SUM\n" +
		"Serial Number: \t\tTEST00000001\nHardware Revision: \t05\nMAC Address: \t\t00 00 5E 00 53 01\n" +
		"Management Uptime: \t5 Days 11 Hours 1 Minute\n\nApplication Module\n---------------\n" +
		"Name: \t\t\tsumx\nVersion: \t\tv7.2.2\n"
	upsPage = "E000: Success\nModel: Smart-UPS SRT 10000\nSKU: SRT10KXLI\nSerial Number: TEST00000002\n" +
		"Firmware Revision: UPS 15.1 (ID1014)\n"
	datePage = "E000: Success\nDate:          05.12.2026\nTime:          9:22:33\nFormat:        dd.mm.yyyy\n" +
		"Time Zone:     +01:00\n"
)

// fakeNMC answers console commands and file copies as a card does.
type fakeNMC struct {
	files    map[string][]byte
	password string
	snmp     string
	setCode  string
	commands []string
	logins   int
	refused  int
	down     int
	mu       sync.Mutex
	// rebootRefused makes the card answer reboot with setCode instead of restarting.
	rebootRefused bool
	// noReboot makes the card close the session after reboot without restarting.
	noReboot bool
	// closeAfterUser makes the card end the session after a password change.
	closeAfterUser bool
	rebooted       bool
}

func newFakeNMC() *fakeNMC {
	return &fakeNMC{
		files:          map[string][]byte{},
		password:       testPassword,
		snmp:           "enabled",
		setCode:        "E000",
		rebootRefused:  false,
		noReboot:       false,
		closeAfterUser: false,
		rebooted:       false,
		commands:       nil,
		logins:         0,
		refused:        0,
		down:           0,
		mu:             sync.Mutex{},
	}
}

func (f *fakeNMC) console(_ context.Context, password string, commands []string) (string, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if f.down > 0 {
		f.down--
		f.rebooted = !f.noReboot

		return "", errDown
	}

	if password != f.password {
		f.refused++

		return "", errRefused
	}

	f.logins++
	// The banner of the console has fields too, which must not pass for those of the pages.
	out := "Name      : banner-name                            Date : 01/02/2026\n" +
		"Up Time   : 9 Days 0 Hours 0 Minutes                 Stat : P+ N+ A+\n\napc>"

	for _, command := range commands {
		f.commands = append(f.commands, command)

		if command == commandReboot && f.rebootRefused {
			out += command + "\n" + f.setCode + ": User Level Denial\napc>"

			continue
		}

		if command == commandReboot {
			f.down = 2

			return out + command + "\n", fmt.Errorf("%w: %s: %w", errSession, command, telnet.ErrClosed)
		}

		out += command + "\n" + f.answer(command) + "\napc>"

		if f.closeAfterUser {
			// As a card that ends the session of a user whose password changed.
			f.closeAfterUser = false

			return out, fmt.Errorf("%w: %s: %w", errSession, firstWord(command), telnet.ErrClosed)
		}
	}

	return out, nil
}

func (f *fakeNMC) answer(command string) string {
	fields := strings.Fields(command)

	system := systemPage
	if f.rebooted {
		system = strings.Replace(system, "5 Days 11 Hours 1 Minute", "0 Days 0 Hours 1 Minute", 1)
	}

	pages := map[string]string{
		commandSystem: system, "about": aboutPage, "upsabout": upsPage, "whoami": "E000: Success\napc",
		commandDate: datePage,
	}
	if page, found := pages[command]; found {
		return page
	}

	switch {
	case command == commandSNMP:
		return "E000: Success\n  SNMPv1:     " + f.snmp + "\n\nAccess Control Summary:\n  Access Control #:\t1\n" +
			"  Community:\t\t" + testCommunity + "\n  Access Type:\t\tread\n  Address:\t\t0.0.0.0\n\n" +
			"  Access Control #:\t2\n  Community:\t\tprivate\n  Access Type:\t\tdisabled\n  Address:\t\t0.0.0.0\n"
	case command == commandSelfTest:
		return f.setCode + ": answer"
	case len(fields) == 3 && fields[0] == commandSNMP && fields[1] == "-S":
		if f.setCode < "E100" {
			f.snmp = fields[2] + "d"
		}

		return f.setCode + ": answer"
	case len(fields) == 7 && fields[0] == "user" && fields[3] == "-cp" && fields[5] == "-pw":
		if fields[4] != f.password {
			return "E102: Parameter Error"
		}

		f.password = fields[6]
		f.closeAfterUser = true

		return "E000: Success"
	default:
		return "E101: Command Not Found"
	}
}

type fakeTransfer struct {
	nmc *fakeNMC
	// putErr, when set, is what Put returns after storing the file.
	putErr error
	name   string
}

func (t *fakeTransfer) Name() string { return t.name }

func (t *fakeTransfer) Get(_ context.Context, remote string) ([]byte, error) {
	t.nmc.mu.Lock()
	defer t.nmc.mu.Unlock()

	return bytes.Clone(t.nmc.files[remote]), nil
}

func (t *fakeTransfer) Put(_ context.Context, remote string, data []byte) error {
	t.nmc.mu.Lock()
	defer t.nmc.mu.Unlock()

	t.nmc.files[remote] = bytes.Clone(data)

	return t.putErr
}

// testCard returns a card on the fake, the request with its output and the configuration path.
func testCard(t *testing.T, fake *fakeNMC, args map[string]any) (*card, *action.Request, *bytes.Buffer) {
	t.Helper()

	dir := t.TempDir()
	writePrivate(t, filepath.Join(dir, "current"), testPassword+"\n")

	path := filepath.Join(dir, "netbrida.yaml")
	writePrivate(t, path, "global:\n  user: apc\n  password_file: "+filepath.Join(dir, "current")+
		"\n  backups: "+filepath.Join(dir, "backups")+"\ndevices:\n  ups1:\n    address: 192.0.2.10\n    type: ups\n")

	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}

	values := action.NewArgs()
	for name, value := range args {
		values.Set(name, value)
	}

	var out bytes.Buffer

	req := action.NewRequest(cfg, "ups1", cfg.Devices["ups1"], values, secret.NewMasker(&out))
	req.Family = families()[0]

	return &card{
		req: req, console: fake.console,
		files: func(context.Context) (transfer, error) {
			return &fakeTransfer{nmc: fake, putErr: nil, name: viaFTP}, nil
		},
		firstPause: time.Millisecond, retry: time.Millisecond, limit: time.Minute,
	}, req, &out
}

func writePrivate(t *testing.T, path, text string) {
	t.Helper()

	err := os.WriteFile(path, []byte(text), 0o600)
	if err != nil {
		t.Fatal(err)
	}
}

func output(t *testing.T, req *action.Request, out *bytes.Buffer) string {
	t.Helper()

	err := req.Masker.Flush()
	if err != nil {
		t.Fatal(err)
	}

	return out.String()
}

func TestUptimeShowsNameModelFirmwareAndUptime(t *testing.T) {
	t.Parallel()

	fake := newFakeNMC()
	nmc, req, out := testCard(t, fake, nil)

	err := nmc.uptime(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	want := "name: ups-test\nmodel: Smart-UPS SRT 10000 (card AP9537SUM)\nfirmware: aos:v7.2.2 sumx:v7.2.2\n" +
		"uptime: 5 Days 11 Hours 1 Minute\n"
	if got := output(t, req, out); got != want {
		t.Fatalf("uptime output:\n%s\nwant:\n%s", got, want)
	}
}

func TestClockReadsTheDeclaredFormat(t *testing.T) {
	t.Parallel()

	nmc, req, out := testCard(t, newFakeNMC(), nil)

	err := nmc.clock(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	got := output(t, req, out)
	for _, want := range []string{
		"device: 2026-12-05 09:22:33 +01:00\n", "shown:  05.12.2026 9:22:33 (dd.mm.yyyy) UTC+01:00\n", "drift:  device ",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("clock output = %q; want %q", got, want)
		}
	}

	// Without the format and zone lines, the generic reader takes the date as this host's local time.
	reading, err := cardClock("Date : 01/02/2026\napc>date\nE000: Success\nDate: 2026-12-05\nTime: 09:22:33\n")
	if err != nil || reading.Zoned || !reading.Time.Equal(time.Date(2026, 12, 5, 9, 22, 33, 0, uniform.Unzoned())) {
		t.Fatalf("cardClock without format = %+v, %v", reading, err)
	}

	_, err = cardClock("apc>date\nE000: Success\nDate: 31.02.2026\nTime: 9:22:33\nFormat: dd.mm.yyyy\n")
	if !errors.Is(err, errUnexpected) {
		t.Fatalf("cardClock of 31 February error = %v; want errUnexpected", err)
	}
}

func TestSNMPShowsAndChangesTheAgentWithoutCommunities(t *testing.T) {
	t.Parallel()

	fake := newFakeNMC()
	nmc, req, out := testCard(t, fake, nil)

	err := nmc.snmp(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	got := output(t, req, out)
	if got != "ups1: SNMPv1 enabled\n  access 1: read from 0.0.0.0\n  access 2: disabled from 0.0.0.0\n" ||
		strings.Contains(got, testCommunity) {
		t.Fatalf("snmp show output:\n%s", got)
	}

	nmc, req, out = testCard(t, fake, map[string]any{uniform.ParamState: "disable"})

	err = nmc.snmp(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	if fake.snmp != "disabled" || !strings.HasPrefix(output(t, req, out), "ups1: SNMPv1 disabled\n") {
		t.Fatalf("snmp disable left %q", fake.snmp)
	}

	fake.setCode = codeReboot
	nmc, req, out = testCard(t, fake, map[string]any{uniform.ParamState: "enable"})

	err = nmc.snmp(t.Context())
	if err != nil || !strings.Contains(output(t, req, out), "after a reboot") {
		t.Fatalf("snmp enable with E002: %v", err)
	}

	fake.setCode = codeDenied
	nmc, _, _ = testCard(t, fake, map[string]any{uniform.ParamState: "disable"})

	err = nmc.snmp(t.Context())
	if !errors.Is(err, errResult) || fake.snmp != "enabled" {
		t.Fatalf("snmp refused by the card: error %v, state %q", err, fake.snmp)
	}

	nmc, _, _ = testCard(t, fake, map[string]any{uniform.ParamState: "off"})

	err = nmc.snmp(t.Context())
	if !errors.Is(err, action.ErrArguments) {
		t.Fatalf("snmp state off error = %v; want ErrArguments", err)
	}
}

func TestRebootWaitsForTheCardToComeBack(t *testing.T) {
	t.Parallel()
	// With simulated time the limit of a card that does not restart ends after the same retries on any machine.
	synctest.Test(t, rebootWaitsForTheCardToComeBack)
}

func rebootWaitsForTheCardToComeBack(t *testing.T) {
	t.Helper()

	fake := newFakeNMC()
	nmc, req, out := testCard(t, fake, nil)

	err := nmc.reboot(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	if !slices.Equal(fake.commands, []string{commandReboot, commandSystem}) ||
		!strings.Contains(output(t, req, out), "ups1: answers after") {
		t.Fatalf("reboot commands %q", fake.commands)
	}

	fake.commands = nil
	fake.setCode = codeDenied
	fake.rebootRefused = true
	nmc, _, _ = testCard(t, fake, nil)

	err = nmc.reboot(t.Context())
	if !errors.Is(err, errResult) || !slices.Equal(fake.commands, []string{commandReboot}) {
		t.Fatalf("reboot the card refused: %v, commands %q", err, fake.commands)
	}

	fake.rebootRefused = false
	fake.noReboot = true
	fake.rebooted = false
	nmc, _, _ = testCard(t, fake, nil)
	nmc.limit = 5 * time.Millisecond

	err = nmc.reboot(t.Context())
	if err == nil || !errors.Is(err, errUnexpected) || !strings.Contains(err.Error(), "has not restarted") {
		t.Fatalf("a card that does not restart: %v", err)
	}

	fake.password = "Other123"
	nmc, _, _ = testCard(t, fake, nil)

	err = nmc.reboot(t.Context())
	if !errors.Is(err, errRefused) || fake.refused != 1 {
		t.Fatalf("reboot with a refused password: %v, refusals %d", err, fake.refused)
	}
}

func TestBackupAndRestoreCopyConfigINI(t *testing.T) {
	t.Parallel()

	fake := newFakeNMC()
	ini := []byte("; Schneider Electric\n[NetworkTCP/IP]\nSystemIP=192.0.2.10\n")
	fake.files[configINI] = ini

	nmc, req, out := testCard(t, fake, nil)

	err := nmc.backup(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	saved, err := filepath.Glob(filepath.Join(req.Backups(), "ups1-*-config.ini"))
	if err != nil || len(saved) != 1 {
		t.Fatalf("backups %v, %v", saved, err)
	}

	data, err := os.ReadFile(saved[0])
	if err != nil || !bytes.Equal(data, ini) || !strings.Contains(output(t, req, out), "config.ini by ftp") {
		t.Fatalf("backup %q, %v", data, err)
	}

	fake.files[configINI] = []byte("<html>error</html>")
	nmc, _, _ = testCard(t, fake, nil)

	err = nmc.backup(t.Context())
	if !errors.Is(err, errUnexpected) {
		t.Fatalf("backup of an error page: %v", err)
	}

	nmc, req, _ = testCard(t, fake, map[string]any{uniform.ParamFile: "restore.ini"})

	err = os.MkdirAll(req.Backups(), 0o700)
	if err != nil {
		t.Fatal(err)
	}

	writePrivate(t, filepath.Join(req.Backups(), "restore.ini"), string(ini))

	err = nmc.restore(t.Context())
	if err != nil || !bytes.Equal(fake.files[configINI], ini) {
		t.Fatalf("restore: %v, card has %q", err, fake.files[configINI])
	}

	writePrivate(t, filepath.Join(req.Backups(), "bad.ini"), "not a configuration\n")
	nmc.req.Args.Set(uniform.ParamFile, "bad.ini")

	err = nmc.restore(t.Context())
	if !errors.Is(err, action.ErrArguments) {
		t.Fatalf("restore of a file without sections: %v", err)
	}
}

// The card applies a restored config.ini at once and may drop the connection meanwhile: once it confirmed the
// copy, a failed logout is only reported, as for upload.
func TestRestoreReportsALostLogoutAfterTheCopy(t *testing.T) {
	t.Parallel()

	fake := newFakeNMC()
	ini := []byte("[NetworkTCP/IP]\nSystemIP=192.0.2.10\n")
	nmc, req, out := testCard(t, fake, map[string]any{uniform.ParamFile: "restore.ini"})

	lost := fmt.Errorf("%w: %w", errLogout, io.ErrUnexpectedEOF)
	nmc.files = func(context.Context) (transfer, error) {
		return &fakeTransfer{nmc: fake, putErr: lost, name: viaFTP}, nil
	}

	err := os.MkdirAll(req.Backups(), 0o700)
	if err != nil {
		t.Fatal(err)
	}

	writePrivate(t, filepath.Join(req.Backups(), "restore.ini"), string(ini))

	err = nmc.restore(t.Context())
	if err != nil || !bytes.Equal(fake.files[configINI], ini) ||
		!strings.Contains(output(t, req, out), "closing FTP: unexpected EOF") {
		t.Fatalf("restore with a lost logout: %v, card has %q", err, fake.files[configINI])
	}
}

func TestPasswordChangesChecksAndRecords(t *testing.T) {
	t.Parallel()

	fake := newFakeNMC()
	next := filepath.Join(t.TempDir(), "next")
	nmc, req, out := testCard(t, fake, map[string]any{passwd.ParamFile: next})

	err := passwd.Change(t.Context(), req, &nmcDevice{card: nmc})
	if err != nil {
		t.Fatal(err)
	}

	generated, err := os.ReadFile(next) //nolint:gosec // The test's own file.
	if err != nil {
		t.Fatal(err)
	}

	newPassword := strings.TrimSpace(string(generated))

	recorded, err := config.Load(req.Config.Path)
	if err != nil {
		t.Fatal(err)
	}

	entry, err := recorded.Device("ups1")
	if err != nil {
		t.Fatal(err)
	}

	text := output(t, req, out)
	if fake.password != newPassword || entry.Credentials.PasswordFile != next ||
		strings.Contains(text, newPassword) || strings.Contains(text, testPassword) || fake.logins != 3 {
		t.Fatalf("card password changed %v, logins %d, output %q", fake.password == newPassword, fake.logins, text)
	}

	session := &nmcSession{card: nmc, password: newPassword}

	err = session.Change(t.Context(), "apc", newPassword, "two words")
	if !errors.Is(err, action.ErrArguments) {
		t.Fatalf("Change to a password with a space: %v", err)
	}
}

// fakeLine is a telnet console of a card: it prompts for the user and the password and then answers each
// command, closing after closeAfter.
type fakeLine struct {
	pending    string
	password   string
	closeAfter string
	sent       []string
	state      int
	closed     bool
}

func (l *fakeLine) Send(text string) error {
	l.sent = append(l.sent, text)

	switch {
	case l.state == 0:
		l.pending += text + "\r\nPassword  : "
		l.state = 1
	case l.state == 1 && text == l.password:
		l.pending += "***\r\n\r\nSchneider Electric  Network Management Card\r\nUser : Super User\r\n\r\napc>"
		l.state = 2
	case l.state == 1:
		l.pending += "***\r\n\r\nUser Name : "
		l.state = 0
	case text == l.closeAfter:
		l.pending += text + "\r\n"
		l.closed = true
	default:
		l.pending += text + "\r\nE000: Success\r\n\x1b[2Kanswer to " + text + "\r\n\r\napc>"
	}

	return nil
}

func (l *fakeLine) Expect(_ context.Context, pattern *regexp.Regexp, _ time.Duration) (string, error) {
	if match := pattern.FindStringIndex(l.pending); match != nil {
		text := l.pending[:match[1]]
		l.pending = l.pending[match[1]:]

		return text, nil
	}

	text := l.pending
	l.pending = ""

	if l.closed {
		return text, telnet.ErrClosed
	}

	return text, telnet.ErrTimeout
}

func (*fakeLine) Close() error { return nil }

func newFakeLine(closeAfter string) *fakeLine {
	return &fakeLine{
		pending: "\r\nUser Name : ", password: testPassword, closeAfter: closeAfter, sent: nil, state: 0,
		closed: false,
	}
}

func TestPromptSessionLogsInRunsCommandsAndStopsWhenRefused(t *testing.T) {
	t.Parallel()

	line := newFakeLine("")

	transcript, err := promptSession(t.Context(), line, "apc", testPassword, []string{commandSystem, commandSNMP})
	if err != nil {
		t.Fatal(err)
	}

	if !slices.Equal(line.sent, []string{"apc", testPassword, commandSystem, commandSNMP, commandExit}) ||
		!strings.Contains(transcript, "apc>system\nE000: Success\nanswer to system\n") ||
		strings.Contains(transcript, testPassword) || strings.Contains(transcript, "\x1b") {
		t.Fatalf("sent %q, transcript %q", line.sent, transcript)
	}

	_, err = result(transcript, commandSNMP)
	if err != nil {
		t.Fatal(err)
	}

	line = newFakeLine("")

	_, err = promptSession(t.Context(), line, "apc", "Wrong123", []string{"system"})
	if !errors.Is(err, errRefused) || !slices.Equal(line.sent, []string{"apc", "Wrong123"}) {
		t.Fatalf("refused login: %v, sent %q", err, line.sent)
	}

	line = newFakeLine(commandReboot)

	_, err = promptSession(t.Context(), line, "apc", testPassword, []string{commandReboot})
	if !errors.Is(err, errSession) {
		t.Fatalf("a card that closes after reboot: %v", err)
	}
}

func TestResultReadsTheAnswerCode(t *testing.T) {
	t.Parallel()

	for transcript, want := range map[string]string{
		"apc>snmp -S enable\nE002: Success\n\napc>":         "E002",
		"apc>snmp -S enable\nE104: User Level Denial\napc>": codeDenied,
	} {
		code, err := result(transcript, "snmp -S enable")
		if code != want || (err != nil) != (want == codeDenied) {
			t.Errorf("result(%q) = %q, %v", transcript, code, err)
		}
	}

	_, err := result("apc>user -n apc -cp a -pw b\n", "user -n apc -cp a -pw b")
	if !errors.Is(err, errUnexpected) || strings.Contains(err.Error(), "-pw") {
		t.Fatalf("result without a code: %v", err)
	}
}

func TestSpecsFormACatalogWithTheUniformFunctions(t *testing.T) {
	t.Parallel()

	catalog, err := action.NewCatalog([]action.Kind{ups.Kind()}, Specs())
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

func TestCheckLogsInToTheConsoleOnly(t *testing.T) {
	t.Parallel()

	fake := newFakeNMC()
	nmc, req, out := testCard(t, fake, nil)

	err := nmc.check(t.Context())
	if err != nil || output(t, req, out) != "ups1 (apc-nmc): console login as apc accepted\n" || fake.logins != 1 {
		t.Fatalf("check = %q, %v after %d logins", out.String(), err, fake.logins)
	}

	fake.password = "changed"

	err = nmc.check(t.Context())
	if !errors.Is(err, errRefused) {
		t.Fatalf("check with a wrong password error = %v", err)
	}

	web, _, _ := testCard(t, fake, map[string]any{uniform.ParamVia: uniform.ViaWeb})

	err = web.check(t.Context())
	if !errors.Is(err, action.ErrUnsupported) {
		t.Fatalf("check of the web error = %v", err)
	}
}

// With a refused password the commands would be taken as another login, which counts towards locking the account.
func TestInfoLogsInOnceAndTellsARefusedPassword(t *testing.T) {
	t.Parallel()

	fake := newFakeNMC()
	nmc, req, out := testCard(t, fake, nil)

	err := nmc.info(t.Context())
	if text := output(t, req, out); err != nil || !strings.Contains(text, "apc>"+commandSystem+"\n") {
		t.Fatalf("info = %q, %v", text, err)
	}

	fake.password = "changed"

	err = nmc.info(t.Context())
	if !errors.Is(err, errRefused) || fake.refused != 1 {
		t.Fatalf("info with a refused password = %v after %d logins", err, fake.refused)
	}

	_, err = nmc.versions(t.Context())
	if !errors.Is(err, errRefused) {
		t.Fatalf("versions with a refused password = %v", err)
	}

	web, _, _ := testCard(t, fake, map[string]any{uniform.ParamVia: uniform.ViaWeb})

	err = info(t.Context(), web.req)
	if !errors.Is(err, action.ErrArguments) {
		t.Fatalf("info by the web = %v; want ErrArguments", err)
	}
}

// A file of the card fetched with download is no backup: it must not pass for the latest one.
func TestADownloadIsNotTheLatestBackup(t *testing.T) {
	t.Parallel()

	req := request(t, nil)

	_, err := saveDownload(req, "event.txt", []byte("Date\tTime\n"))
	if err != nil {
		t.Fatal(err)
	}

	files, stamp, err := backups.Latest(req.Backups(), req.Name)
	if err != nil || len(files) != 0 {
		t.Fatalf("a card never backed up has the latest backup %v of %s, %v", files, stamp, err)
	}
}

func TestADownloadCannotBeAnotherDevicesBackup(t *testing.T) {
	t.Parallel()

	req := request(t, nil)

	_, err := saveDownload(req, configINI, []byte("[Network]\n"))
	if err != nil {
		t.Fatal(err)
	}

	files, _, err := backups.Latest(req.Backups(), req.Name+"-download")
	if err != nil || len(files) != 0 {
		t.Fatalf("download of config.ini taken for another device's backup: %v, %v", files, err)
	}
}
