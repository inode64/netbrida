package tplinknew

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/backups"
	"github.com/inode64/netbrida/internal/device/switches"
	"github.com/inode64/netbrida/internal/device/switches/switchtest"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/transport/telnet"
)

const (
	snmpEnabled = "\r\nSNMP agent is enabled.\r\n12 SNMP packets input\r\n"

	configDownload = "/data/sysConfigBackup.cfg"

	showStatus        = "show interface status"
	showConfiguration = "show interface configuration"
	showSNMP          = "show snmp-server"
	showSystem        = "show system-info"
	consoleEnable     = "enable"
	consolePaging     = "terminal length 0"
	consoleReboot     = "reboot"
	saveQuestion      = "Save current configuration? (Y/N):"
	rebootQuestion    = "Start to reboot system? (Y/N):"
	// configMode is the mode configure leads to, shown in the prompt.
	configMode = "config"
)

// fixture reads a console output of testdata: Omada SG3210 and JetStream T2600G and TL-SG3428 answers with
// the descriptions, names and addresses replaced, sent with the line ends of the console.
func fixture(t *testing.T, name string) string {
	t.Helper()

	data, err := os.ReadFile(filepath.Join("testdata", name)) //nolint:gosec // The tests name files of testdata.
	if err != nil {
		t.Fatal(err)
	}

	return strings.ReplaceAll(string(data), "\n", "\r\n")
}

// fakeConsole answers like the telnet console of a TP-Link switch: the login, a prompt after each line in
// the mode the line leads to, the outputs of show commands and the questions of reboot.
type fakeConsole struct {
	outputs map[string]string
	// changes holds, for a command, the show command whose output it changes and that new output.
	changes map[string][2]string
	refused map[string]bool
	buffer  string
	mode    string
	// afterPassword, when set, is the answer to any password, as a console that is locked out.
	afterPassword string
	// logLine, when set, follows the password prompt, as a log line the console prints at any moment;
	// commandLog, when set, comes before the output of every command and after the prompt that ends it.
	logLine    string
	commandLog string
	sent       []string
	questions  []string
	stage      int
	enabled    bool
	closed     bool
	// lfcr ends lines with LF CR, as the T2600G-28TS 2.0 console does.
	lfcr bool
}

const (
	stageUser = iota
	stagePassword
	stageCommands
	stageReboot
)

func newFakeConsole(outputs map[string]string) *fakeConsole {
	return &fakeConsole{
		outputs: outputs, changes: map[string][2]string{}, refused: map[string]bool{}, sent: nil,
		buffer: "\r\n***** User Access Login *****\r\n\r\nUser:", mode: "",
		questions: []string{saveQuestion, rebootQuestion}, afterPassword: "",
		stage: stageUser, enabled: false, closed: false, lfcr: false, logLine: "", commandLog: "",
	}
}

func (f *fakeConsole) Send(text string) error {
	if f.closed {
		return telnet.ErrClosed
	}

	f.sent = append(f.sent, text)

	switch f.stage {
	case stageUser:
		f.add(text + "\r\nPassword:" + f.logLine)
		f.stage = stagePassword
	case stagePassword:
		f.stage = stageUser
		switch {
		case f.afterPassword != "":
			f.buffer = ""
			f.add(f.afterPassword)
		case text == testPassword:
			f.stage = stageCommands
			f.buffer = ""
			f.add("\r\n\r\n" + f.prompt())
		default:
			f.add("\r\nUser:")
		}
	case stageReboot:
		f.answer(text)
	default:
		f.command(text)
	}

	return nil
}

func (f *fakeConsole) Expect(_ context.Context, pattern *regexp.Regexp, _ time.Duration) (string, error) {
	if match := pattern.FindStringIndex(f.buffer); match != nil {
		text := f.buffer[:match[1]]
		f.buffer = f.buffer[match[1]:]

		return text, nil
	}

	text := f.buffer
	f.buffer = ""

	if f.closed {
		return text, telnet.ErrClosed
	}

	return text, telnet.ErrTimeout
}

func (f *fakeConsole) Close() error {
	f.closed = true

	return nil
}

func (f *fakeConsole) prompt() string {
	if f.mode != "" {
		return "SW1(" + f.mode + ")#"
	}

	if f.enabled {
		return "SW1#"
	}

	return "SW1>"
}

func (f *fakeConsole) answer(text string) {
	f.add(text + "\r\n")

	if text == "Y" || len(f.questions) == 0 {
		f.closed = true

		return
	}

	f.add(f.questions[0])
	f.questions = f.questions[1:]
}

func (f *fakeConsole) command(text string) {
	if change, found := f.changes[text]; found {
		f.outputs[change[0]] = change[1]
	}

	output := f.outputs[text]

	switch {
	case f.refused[text]:
		output = "---^\r\nError: Bad command\r\n"
	case text == consoleEnable:
		f.enabled = true
	case text == commandConfigure:
		f.mode = configMode
	case strings.HasPrefix(text, "interface "):
		f.mode = "config-if"
	case text == commandEnd:
		f.mode = ""
	case text == commandSave:
		output = "Saving user config OK!\r\n"
	case text == consoleReboot:
		f.add(text + "\r\n" + f.questions[0])
		f.questions = f.questions[1:]
		f.stage = stageReboot

		return
	case text == commandExit:
		f.exit()
	}

	if !f.closed {
		f.add(text + "\r\n" + f.commandLog + output + f.prompt() + f.commandLog)
	}
}

// add queues console output, with the line endings of the console.
func (f *fakeConsole) add(text string) {
	if f.lfcr {
		text = strings.ReplaceAll(text, "\r\n", "\n\r")
	}

	f.buffer += text
}

func (f *fakeConsole) exit() {
	switch {
	case f.mode == "config-if":
		f.mode = configMode
	case f.mode != "":
		f.mode = ""
	case f.enabled:
		f.enabled = false
	default:
		f.closed = true
	}
}

// commands returns what was sent after the login.
func (f *fakeConsole) commands() []string {
	if len(f.sent) < 2 {
		return nil
	}

	return f.sent[2:]
}

func consoleRequest(t *testing.T, args action.Args, console *fakeConsole) (*CLI, *bytes.Buffer, *int) {
	t.Helper()

	req, out := switchtest.Request(t, switches.TPLinkNew, "192.0.2.1", t.TempDir(), args)
	dials := 0

	cli := &CLI{req: req, dial: func(context.Context) (line, error) {
		dials++

		return console, nil
	}}

	return cli, out, &dials
}

func flushed(t *testing.T, cli *CLI, out *bytes.Buffer) string {
	t.Helper()

	err := cli.req.Masker.Flush()
	if err != nil {
		t.Fatal(err)
	}

	return out.String()
}

func TestConsoleInterfacesJoinStatusAndConfiguration(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name, status, configuration string
		want                        []string
	}{
		{
			name: "omada", status: fixture(t, "omada-status.txt"), configuration: fixture(t, "omada-configuration.txt"),
			want: []string{
				`(?m)^Gi1/0/1 +up +1000M Full +copper(?: +-){5} +Uplink A$`, `(?m)^Gi1/0/2 +down +- +copper(?: +-){5} +Printer$`,
				`(?m)^Gi1/0/3 +disabled +- +copper(?: +-){6}$`, `(?m)^Gi1/0/9 +up +100M Half +fiber(?: +-){6}$`,
			},
		},
		{
			name: "jetstream", status: fixture(t, "jetstream-status.txt"),
			configuration: fixture(t, "jetstream-configuration.txt"),
			want: []string{
				`(?m)^Gi1/0/1 +down +- +copper(?: +-){6}$`,
				`(?m)^Gi1/0/2 +up +1000M Full +copper(?: +-){5} +Wifi AP$`,
			},
		},
	} {
		console := newFakeConsole(map[string]string{showStatus: test.status, showConfiguration: test.configuration})
		cli, out, _ := consoleRequest(t, action.NewArgs(), console)

		err := cli.Interfaces(t.Context())
		if err != nil {
			t.Fatalf("%s: interfaces error = %v", test.name, err)
		}

		text := flushed(t, cli, out)
		for _, want := range test.want {
			if !regexp.MustCompile(want).MatchString(text) {
				t.Fatalf("%s: interfaces output %q does not match %s", test.name, text, want)
			}
		}

		wantSent := []string{consoleEnable, consolePaging, showStatus, showConfiguration, commandExit, commandExit}
		if fmt.Sprint(console.commands()) != fmt.Sprint(wantSent) || !console.closed {
			t.Fatalf("%s: commands = %q, closed %v", test.name, console.commands(), console.closed)
		}
	}
}

// The answers of an SG2210MP 4.20 set by the time dialog.
const (
	systemTime = "    Current time source : NTP Server\r\n    Current system time : Sun Dec  6 09:51:29 2026\r\n"
	ntpTime    = "    Time zone : UTC+01:00\r\n\t  NTP server 1: 192.0.2.254\r\n\t  NTP server 2: 192.0.2.254\r\n" +
		"    Update Rate: 12 hour(s)\r\n"
	dstTime = "    DST starts at 01:00:00 on Last Sun in Mar\r\n    DST ends  at  01:00:00 on Last Sun in Oct\r\n" +
		"    DST offset is 60\r\n    DST configuration is recurring (Europe)\r\n"
)

// The clock reads the time zone and summer time in the same session, after the clock; another zone, or no
// summer time, differs from the time dialog.
func TestConsoleClockComparesTheZoneAndSummerTime(t *testing.T) {
	t.Parallel()

	for _, test := range []struct{ ntp, dst, rule string }{
		{ntp: ntpTime, dst: dstTime, rule: "rule:   Central European time with its summer time\n"},
		{
			ntp: strings.Replace(ntpTime, "UTC+01:00", "UTC", 1), dst: "",
			rule: "rule:   not Central European time with its summer time: time zone is UTC, not UTC+01:00; " +
				"DST configuration is missing, not recurring (Europe); DST offset is missing, not 60\n",
		},
	} {
		console := newFakeConsole(map[string]string{
			"show system-time": systemTime, "show system-time ntp": test.ntp, "show system-time dst": test.dst,
		})
		cli, out, dials := consoleRequest(t, action.NewArgs(), console)

		err := cli.Clock(t.Context())
		if err != nil {
			t.Fatal(err)
		}

		text := flushed(t, cli, out)
		if !strings.Contains(text, "device: 2026-12-06 09:51:29") || !strings.HasSuffix(text, test.rule) ||
			*dials != 1 {
			t.Fatalf("clock output after %d logins = %q; want the clock and %q", *dials, text, test.rule)
		}
	}
}

// Consoles end their lines with CR LF, or LF CR as the T2600G-28TS 2.0 does.
func TestConsoleUptimeReadsSystemInfo(t *testing.T) {
	t.Parallel()

	for _, lfcr := range []bool{false, true} {
		console := newFakeConsole(map[string]string{showSystem: fixture(t, "system-info.txt")})
		console.lfcr = lfcr
		cli, out, _ := consoleRequest(t, action.NewArgs(), console)

		err := cli.Uptime(t.Context())
		if err != nil {
			t.Fatalf("LF CR %v: %v", lfcr, err)
		}

		text := flushed(t, cli, out)
		for _, want := range []string{
			"name: SW1\n", "model: TL-SG3428 2.0\n", "firmware: 2.0.11 Build 20230602 Rel.76586\n",
			"uptime: 5 day - 23 hour - 52 min - 5 sec\n",
		} {
			if !strings.Contains(text, want) {
				t.Fatalf("LF CR %v: uptime output %q lacks %q", lfcr, text, want)
			}
		}
	}
}

// The console prints a log line, such as the logout of the session before, at any moment: right after the
// login prompts too, and with no line break before it. An SG2210MP 4.20 answered
// "User:#2026-12-06 08:21:43,[User]/5/Logout the CLI."; the login must still go on.
func TestConsoleLoginToleratesLogLinesAfterThePrompts(t *testing.T) {
	t.Parallel()

	const logLine = "#2026-12-06 07:50:00,[User]/5/Logout the CLI.\r\n"

	for _, line := range []string{logLine, "\r\n" + logLine} {
		for _, lfcr := range []bool{false, true} {
			console := newFakeConsole(map[string]string{showSystem: fixture(t, "system-info.txt")})
			console.lfcr = lfcr
			console.add(line)
			console.logLine = line
			cli, out, _ := consoleRequest(t, action.NewArgs(), console)

			err := cli.Uptime(t.Context())
			if err != nil {
				t.Fatalf("log %q, LF CR %v: uptime with log lines after the prompts: %v", line, lfcr, err)
			}

			if text := flushed(t, cli, out); !strings.Contains(text, "name: SW1\n") {
				t.Fatalf("log %q, LF CR %v: uptime output %q lacks the name", line, lfcr, text)
			}

			if len(console.sent) < 2 || console.sent[0] != cli.req.User() || console.sent[1] != testPassword {
				t.Fatalf("log %q, LF CR %v: sent %q; want the user and then the password", line, lfcr,
					console.sent)
			}
		}
	}
}

// A log line may also come in the output of a command and right after the prompt that ends it: the command
// still ends there, and its output leaves the log line out.
func TestConsoleCommandsTolerateLogLines(t *testing.T) {
	t.Parallel()

	for _, lfcr := range []bool{false, true} {
		console := newFakeConsole(map[string]string{showSystem: fixture(t, "system-info.txt")})
		console.lfcr = lfcr
		console.commandLog = "#2026-12-06 08:00:00,[Port]/5/Gi1/0/3 changed state to up.\r\n"
		cli, out, _ := consoleRequest(t, action.NewArgs(), console)

		err := cli.Uptime(t.Context())
		if err != nil {
			t.Fatalf("LF CR %v: uptime with log lines around the commands: %v", lfcr, err)
		}

		text := flushed(t, cli, out)
		if !strings.Contains(text, "name: SW1\n") || strings.Contains(text, "changed state") {
			t.Fatalf("LF CR %v: uptime output %q; want the name and no log line", lfcr, text)
		}

		console = newFakeConsole(map[string]string{showSystem: fixture(t, "system-info.txt")})
		console.lfcr = lfcr
		console.commandLog = "#2026-12-06 08:00:00,[Port]/5/Gi1/0/3 changed state to up.\r\n"
		cli, _, _ = consoleRequest(t, action.NewArgs(), console)

		logged, err := cli.open(t.Context())
		if err != nil {
			t.Fatal(err)
		}

		output, err := logged.run(t.Context(), showSystem, promptTimeout)
		if err != nil || strings.Contains(output, "changed state") || !logged.Alive(t.Context()) {
			t.Fatalf("LF CR %v: run = %q, %v; want the output without the log line and the session alive", lfcr,
				output, err)
		}
	}
}

func TestConsoleSNMPChangesSavesAndShows(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		state  string
		output string
		want   []string
	}{
		{state: "", output: "enabled", want: []string{showSNMP}},
		{
			state: uniform.StateDisable, output: "disabled",
			want: []string{commandConfigure, "no snmp-server", commandEnd, commandSave, showSNMP},
		},
		{
			state: uniform.StateEnable, output: "enabled",
			want: []string{commandConfigure, "snmp-server", commandEnd, commandSave, showSNMP},
		},
	} {
		args := action.NewArgs()
		args.Set(uniform.ParamState, test.state)

		console := newFakeConsole(map[string]string{showSNMP: snmpEnabled})
		console.changes["no snmp-server"] = [2]string{showSNMP, "\r\nSNMP agent is disabled.\r\n"}
		cli, out, _ := consoleRequest(t, args, console)

		err := cli.SNMP(t.Context())
		if err != nil {
			t.Fatalf("snmp %q error = %v", test.state, err)
		}

		want := append(append([]string{consoleEnable, consolePaging}, test.want...), commandExit, commandExit)
		if fmt.Sprint(console.commands()) != fmt.Sprint(want) {
			t.Fatalf("snmp %q commands = %q; want %q", test.state, console.commands(), want)
		}

		if text := flushed(t, cli, out); !strings.Contains(text, "sw1: SNMP agent "+test.output+"\n") {
			t.Fatalf("snmp %q output = %q", test.state, text)
		}
	}

	args := action.NewArgs()
	args.Set(uniform.ParamState, "on")
	cli, _, dials := consoleRequest(t, args, newFakeConsole(nil))

	err := cli.SNMP(t.Context())
	if !errors.Is(err, action.ErrArguments) || *dials != 0 {
		t.Fatalf("snmp state=on error = %v after %d connections; want ErrArguments before connecting", err, *dials)
	}
}

func TestConsolePortsSetAndClearDescriptions(t *testing.T) {
	t.Parallel()

	args := action.NewArgs()
	args.Set("descriptions", []string{"Gi1/0/2|Printer", "Gi1/0/3|", "Te1/0/25|Uplink 2"})

	configuration := fixture(t, "omada-configuration.txt")
	console := newFakeConsole(map[string]string{showConfiguration: configuration})
	console.changes[`description "Uplink 2"`] = [2]string{
		showConfiguration,
		strings.TrimSpace(
			configuration,
		) + "\r\n Te1/0/25  Enable      10G       Auto      Disable     Uplink 2\r\n\r\n",
	}
	cli, out, _ := consoleRequest(t, args, console)

	err := cli.Ports(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	want := []string{
		consoleEnable, consolePaging, commandConfigure, "interface gigabitEthernet 1/0/2", `description "Printer"`,
		commandExit, "interface gigabitEthernet 1/0/3", "no description", commandExit,
		"interface ten-gigabitEthernet 1/0/25", `description "Uplink 2"`, commandExit, commandEnd, commandSave,
		showConfiguration, commandExit, commandExit,
	}
	if fmt.Sprint(console.commands()) != fmt.Sprint(want) {
		t.Fatalf("ports commands = %q; want %q", console.commands(), want)
	}

	text := flushed(t, cli, out)
	if !strings.Contains(text, "sw1: configuration saved\n") || !strings.Contains(text, `sw1: Gi1/0/2: "Printer"`) ||
		!strings.Contains(text, `sw1: Gi1/0/3: ""`) {
		t.Fatalf("ports output = %q", text)
	}

	for _, entry := range []string{
		"2|Printer", "Gi1/0/2|A description of more than sixteen", "Gi1/0/2|bad#char", "Gi1/0/2",
	} {
		args = action.NewArgs()
		args.Set("descriptions", []string{entry})
		cli, _, dials := consoleRequest(t, args, newFakeConsole(nil))

		err = cli.Ports(t.Context())
		if !errors.Is(err, action.ErrArguments) || *dials != 0 {
			t.Fatalf("ports %q error = %v after %d connections; want ErrArguments first", entry, err, *dials)
		}
	}
}

func TestConsoleRefusedCommandStopsBeforeSaving(t *testing.T) {
	t.Parallel()

	args := action.NewArgs()
	args.Set(uniform.ParamState, uniform.StateDisable)

	console := newFakeConsole(nil)
	console.refused["no snmp-server"] = true
	cli, _, _ := consoleRequest(t, args, console)

	err := cli.SNMP(t.Context())
	if err == nil || !errors.Is(err, switches.ErrUnexpected) || !strings.Contains(err.Error(), "Error: Bad command") {
		t.Fatalf("refused command error = %v", err)
	}

	for _, sent := range console.sent {
		if sent == commandSave {
			t.Fatalf("saved after a refused command: %q", console.sent)
		}
	}
}

// A console locked out after failed logins asks for the user and the password and then refuses: that is
// ErrBlocked, so nothing tries again; any other unexpected answer is shown in the error.
func TestConsoleLoginReportsLockoutsAndUnexpectedAnswers(t *testing.T) {
	t.Parallel()

	console := newFakeConsole(nil)
	console.afterPassword = "\r\nToo many login failures. \r\nPlease wait and try again after 266 second(s).\r\n" +
		" Login invalid.\r\n\r\n***** User Access Login *****\r\n\r\nUser:"
	cli, _, _ := consoleRequest(t, action.NewArgs(), console)

	err := cli.Uptime(t.Context())
	if !errors.Is(err, switches.ErrBlocked) || len(console.sent) != 2 {
		t.Fatalf("locked console error = %v, sent %q; want ErrBlocked after the user and the password", err,
			console.sent)
	}

	console = newFakeConsole(nil)
	console.afterPassword = "\r\nPlease change the default password now:"
	cli, _, _ = consoleRequest(t, action.NewArgs(), console)

	err = cli.Uptime(t.Context())
	if err == nil || !errors.Is(err, telnet.ErrTimeout) || !strings.Contains(err.Error(), "change the default") {
		t.Fatalf("unexpected answer error = %v; want a timeout showing the answer", err)
	}
}

func TestConsoleLoginStopsAtARefusal(t *testing.T) {
	t.Parallel()

	console := newFakeConsole(nil)
	console.questions = nil
	cli, _, _ := consoleRequest(t, action.NewArgs(), console)
	cli.req.Config.Global.Credentials.Password = "wrong"

	err := cli.Uptime(t.Context())
	if !errors.Is(err, switches.ErrLogin) || len(console.sent) != 2 {
		t.Fatalf("wrong password error = %v, sent %q; want ErrLogin after the user and the password", err,
			console.sent)
	}

	console = newFakeConsole(nil)
	console.buffer, console.closed = "Password required, but none set\r\n", true
	cli, _, _ = consoleRequest(t, action.NewArgs(), console)

	err = cli.Uptime(t.Context())
	if !errors.Is(err, ErrNoConsole) || len(console.sent) != 0 {
		t.Fatalf("console without password error = %v, sent %q; want ErrNoConsole", err, console.sent)
	}
}

func TestConsoleRebootAnswersNoToSavingAndYesToRebooting(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name      string
		questions []string
		want      []string
	}{
		{
			name:      "save first",
			questions: []string{saveQuestion, rebootQuestion},
			want:      []string{consoleReboot, "N", "Y"},
		},
		{name: "reboot only", questions: []string{"Reboot the switch? [Y/N]:"}, want: []string{consoleReboot, "Y"}},
	} {
		console := newFakeConsole(nil)
		console.questions = test.questions
		cli, out, _ := consoleRequest(t, action.NewArgs(), console)

		session, err := cli.open(t.Context())
		if err == nil {
			err = session.reboot(t.Context(), cli.req)
		}

		if err != nil {
			t.Fatalf("%s: reboot error = %v", test.name, err)
		}

		sent := console.commands()
		if len(sent) < 2 || fmt.Sprint(sent[2:]) != fmt.Sprint(test.want) {
			t.Fatalf("%s: reboot sent %q; want %q", test.name, sent, test.want)
		}

		if text := flushed(t, cli, out); !strings.Contains(text, test.questions[len(test.questions)-1]+" Y") {
			t.Fatalf("%s: reboot output = %q", test.name, text)
		}
	}

	console := newFakeConsole(nil)
	console.questions = []string{saveQuestion}
	cli, _, _ := consoleRequest(t, action.NewArgs(), console)

	session, err := cli.open(t.Context())
	if err == nil {
		err = session.reboot(t.Context(), cli.req)
	}

	if !errors.Is(err, switches.ErrUnexpected) {
		t.Fatalf("reboot that only asks about saving error = %v; want ErrUnexpected", err)
	}
}

// restartingServer serves handler and, when told, stops answering for a moment on the same address, as a
// switch that reboots.
type restartingServer struct {
	handler http.Handler
	server  *http.Server
	address string
	stopped bool
	mu      sync.Mutex
}

func newRestartingServer(t *testing.T, handler http.Handler) *restartingServer {
	t.Helper()

	listener, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	server := &restartingServer{
		handler: handler, server: nil, address: listener.Addr().String(), stopped: false, mu: sync.Mutex{},
	}
	server.serve(listener)

	t.Cleanup(func() {
		server.mu.Lock()
		defer server.mu.Unlock()

		server.stopped = true
		_ = server.server.Close() //nolint:errcheck // Test server.
	})

	return server
}

func (s *restartingServer) serve(listener net.Listener) {
	server := new(http.Server)
	server.Handler = s.handler
	server.ReadHeaderTimeout = time.Second

	s.mu.Lock()
	defer s.mu.Unlock()

	if s.stopped {
		_ = listener.Close() //nolint:errcheck // Test server.

		return
	}

	s.server = server

	go func() { _ = server.Serve(listener) }() //nolint:errcheck // Ends when the test closes it.
}

// restart closes the server once the current answer has gone and serves again a few seconds later.
func (s *restartingServer) restart(ctx context.Context) {
	go func() {
		time.Sleep(100 * time.Millisecond)

		s.mu.Lock()
		_ = s.server.Close() //nolint:errcheck // Test server.
		s.mu.Unlock()

		// Longer than the probe interval of reach, so the wait sees the switch down.
		time.Sleep(4 * time.Second)

		listener, err := new(net.ListenConfig).Listen(ctx, "tcp", s.address)
		if err == nil {
			s.serve(listener)
		}
	}()
}

// maintenanceSwitch answers the backup and reboot forms and leaves the rest to fake, recording every body.
const configExists = "/data/sysConfigIsExists.json"

func maintenanceSwitch(fake *fakeSwitch) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		path := request.URL.Path
		if path != configExists && path != configDownload &&
			path != "/data/sysReboot.json" {
			fake.ServeHTTP(writer, request)

			return
		}

		body, _ := io.ReadAll(request.Body) //nolint:errcheck // Test server.

		fake.mu.Lock()
		fake.bodies[path] = append(fake.bodies[path], string(body))
		fake.mu.Unlock()

		if request.URL.Query().Get("_tid_") != testTID {
			writer.WriteHeader(http.StatusForbidden)

			return
		}

		// As the switches answer: a model gives its values to read and its defaults to load.
		read := strings.Contains(string(body), `"operation":"read"`)

		var answer string

		switch {
		case path == configDownload:
			answer = "!SG3210\n#\nhostname \"SW1\"\n"
		case path == configExists && read:
			answer = `{"success":true,"data":{"exist":1}}`
		case path == configExists:
			answer = `{"success":true,"data":{"exist":0}}`
		case read || strings.Contains(string(body), `"operation":"write"`):
			answer = `{"success":true,"data":{"unit_id":1,"enable":true}}`
		default:
			answer = `{"success":true,"data":{"unit_id":0,"enable":false}}`
		}

		_, _ = io.WriteString(writer, answer) //nolint:errcheck // Test server.
	})
}

func TestBackupDownloadsTheStartupConfiguration(t *testing.T) {
	t.Parallel()

	fake := &fakeSwitch{bodies: map[string][]string{}, mu: sync.Mutex{}}
	server := httptest.NewServer(maintenanceSwitch(fake))
	t.Cleanup(server.Close)

	req, out := switchtest.Request(t, switches.TPLinkNew, strings.TrimPrefix(server.URL, "http://"), t.TempDir(),
		action.NewArgs())

	err := switchtest.Run(t, Specs(), req, uniform.Backup)
	if err != nil {
		t.Fatalf("backup error = %v; output %s", err, out)
	}

	files, err := filepath.Glob(filepath.Join(req.Config.Global.Backups, "sw1-*.cfg"))
	if err != nil || len(files) != 1 {
		t.Fatalf("backup files = %v, %v", files, err)
	}

	data, err := os.ReadFile(files[0])
	if err != nil || !strings.Contains(string(data), `hostname "SW1"`) {
		t.Fatalf("backup = %q, %v", data, err)
	}

	if len(fake.received(configExists)) != 1 || len(fake.received("/data/logout.json")) != 1 {
		t.Fatalf("backup did not check the configuration or log out; output %s", out)
	}
}

func TestRebootSubmitsTheLoadedFormUntickedAndWaits(t *testing.T) {
	t.Parallel()

	fake := &fakeSwitch{bodies: map[string][]string{}, mu: sync.Mutex{}}

	var server *restartingServer

	server = newRestartingServer(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		maintenanceSwitch(fake).ServeHTTP(writer, request)

		if request.URL.Path == "/data/sysReboot.json" && len(fake.received(request.URL.Path)) == 2 {
			server.restart(context.WithoutCancel(request.Context()))
		}
	}))

	req, out := switchtest.Request(t, switches.TPLinkNew, server.address, t.TempDir(), action.NewArgs())

	err := switchtest.Run(t, Specs(), req, uniform.Reboot)
	if err != nil {
		t.Fatalf("reboot error = %v; output %s", err, out)
	}

	bodies := fake.received("/data/sysReboot.json")
	if len(bodies) != 2 {
		t.Fatalf("reboot sent %q; want load and write", bodies)
	}

	var form map[string]any

	err = json.Unmarshal([]byte(bodies[1]), &form)
	enable, isBool := form["enable"].(bool)

	if err != nil || form["operation"] != "write" || !isBool || enable || form["unit_id"] != 1.0 {
		t.Fatalf("reboot form = %q, %v; want the loaded unit with enable false", bodies[1], err)
	}

	if text := out.String(); !strings.Contains(text, "rebooting without saving") ||
		!strings.Contains(text, "back after") {
		t.Fatalf("reboot output = %q", text)
	}
}

func TestRestoreUploadsTheFileAndWaitsForTheReboot(t *testing.T) {
	t.Parallel()

	fake := &fakeSwitch{bodies: map[string][]string{}, mu: sync.Mutex{}}

	var server *restartingServer

	server = newRestartingServer(t, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		fake.ServeHTTP(writer, request)

		if request.URL.Path == "/data/sysConfigRestore.json" {
			server.restart(context.WithoutCancel(request.Context()))
		}
	}))

	req, out := switchtest.Request(t, switches.TPLinkNew, server.address, t.TempDir(), action.NewArgs())

	path, err := uniform.SaveBackup(req, configSuffix, []byte("!SG3210\nhostname \"SW1\"\n"))
	if err != nil {
		t.Fatal(err)
	}

	req.Args.Set(uniform.ParamFile, filepath.Base(path))

	err = switchtest.Run(t, Specs(), req, uniform.Restore)
	if err != nil {
		t.Fatalf("restore error = %v; output %s", err, out)
	}

	bodies := fake.received("/data/sysConfigRestore.json")
	if len(bodies) != 1 || !strings.Contains(bodies[0], `name="file_name"; filename="`+filepath.Base(path)+`"`) ||
		!strings.Contains(bodies[0], `hostname "SW1"`) {
		t.Fatalf("restore upload = %q", bodies)
	}

	if !strings.Contains(out.String(), "back after") {
		t.Fatalf("restore output = %q", out)
	}

	req.Args.Set(uniform.ParamFile, "sw1.txt")

	err = switchtest.Run(t, Specs(), req, uniform.Restore)
	if !errors.Is(err, action.ErrArguments) {
		t.Fatalf("restore of a .txt error = %v; want ErrArguments", err)
	}
}

func TestConsoleChangesTheSwitchIgnoresAreErrors(t *testing.T) {
	t.Parallel()

	outputs := map[string]string{showSNMP: snmpEnabled, showConfiguration: fixture(t, "omada-configuration.txt")}

	args := action.NewArgs()
	args.Set(uniform.ParamState, uniform.StateDisable)
	cli, out, _ := consoleRequest(t, args, newFakeConsole(outputs))

	err := cli.SNMP(t.Context())
	if !errors.Is(err, switches.ErrUnexpected) {
		t.Errorf("snmp disable = %v; output %q", err, flushed(t, cli, out))
	}

	args = action.NewArgs()
	args.Set(switches.ParamDescriptions, []string{"Gi1/0/1|Uplink A", "Gi1/0/2|New text", "Gi1/0/99|"})
	cli, out, _ = consoleRequest(t, args, newFakeConsole(outputs))

	err = cli.Ports(t.Context())
	if err == nil || !errors.Is(err, switches.ErrUnexpected) ||
		!strings.HasSuffix(err.Error(), "to Gi1/0/2, Gi1/0/99") {
		t.Errorf("ports = %v; output %q", err, flushed(t, cli, out))
	}
}

// The console prints its log lines at any moment, also between two rows of a table.
func TestALogLineInsideATableHidesNoPort(t *testing.T) {
	t.Parallel()

	const logLine = "#2026-12-06 07:50:00,[User]/5/Logout the CLI.\r\n"

	status := strings.Replace(fixture(t, "omada-status.txt"), " Gi1/0/3 ", logLine+" Gi1/0/3 ", 1)
	configuration := strings.Replace(fixture(t, "omada-configuration.txt"), " Gi1/0/2 ", logLine+" Gi1/0/2 ", 1)
	cli, out, _ := consoleRequest(t, action.NewArgs(), newFakeConsole(map[string]string{
		showStatus: status, showConfiguration: configuration,
	}))

	err := cli.Interfaces(t.Context())
	if text := flushed(t, cli, out); err != nil || !strings.Contains(text, "Gi1/0/9") ||
		!strings.Contains(text, "disabled") || !strings.Contains(text, "Printer") {
		t.Fatalf("interfaces = %v; output:\n%s", err, text)
	}
}

func TestBackupStoresNoErrorPage(t *testing.T) {
	t.Parallel()

	fake := &fakeSwitch{bodies: map[string][]string{}, mu: sync.Mutex{}}
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path == configDownload {
			http.Error(writer, "503 Service Unavailable", http.StatusServiceUnavailable)

			return
		}

		maintenanceSwitch(fake).ServeHTTP(writer, request)
	}))
	t.Cleanup(server.Close)

	req, out := switchtest.Request(t, switches.TPLinkNew, strings.TrimPrefix(server.URL, "http://"), t.TempDir(),
		action.NewArgs())

	err := switchtest.Run(t, Specs(), req, uniform.Backup)

	files, _, latestErr := backups.Latest(req.Backups(), req.Name)
	if !errors.Is(err, switches.ErrUnexpected) || latestErr != nil || len(files) != 0 {
		t.Fatalf("backup of an HTTP 503 = %v, files %v, %v; output %s", err, files, latestErr, out)
	}
}

func TestRestoreRefusesAWebPage(t *testing.T) {
	t.Parallel()

	fake, address := newFakeSwitch(t)
	req, _ := switchtest.Request(t, switches.TPLinkNew, address, t.TempDir(), action.NewArgs())

	err := switchtest.RestoreAWebPage(t, Specs(), req)
	if sent := fake.received("/data/sysConfigRestore.json"); !errors.Is(err, action.ErrArguments) || len(sent) != 0 {
		t.Fatalf("restore of a web page = %v, sent %q", err, sent)
	}
}
