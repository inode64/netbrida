package tplinknew

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/device/switches"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/transport/telnet"
	"github.com/inode64/netbrida/internal/transport/web"
)

// The console is a Cisco-like CLI over telnet, shared by the T2600G of the older family. A session waits for
// each prompt instead of pausing: saving takes a while and the reboot asks questions whose answer depends on
// their text.
const (
	promptTimeout = 30 * time.Second
	// aliveTimeout is the wait for the prompt of a kept session, which answers at once when alive.
	aliveTimeout = 5 * time.Second
	// consoleSession is the kind of session show and change keep between runs.
	consoleSession = "console"
	// copyTimeout bounds copy running-config startup-config.
	copyTimeout = 120 * time.Second
	// maxQuestions bounds the questions the reboot command may ask.
	maxQuestions = 3
	// descriptionLength is the longest port description the web and the console take.
	descriptionLength = 16

	// communityLength is the longest community the console takes.
	communityLength = 255

	showCommunity    = "show snmp-server community"
	commandSave      = "copy running-config startup-config"
	commandConfigure = "configure"
	commandEnd       = "end"
	commandExit      = "exit"
	statusLinkUp     = "LinkUp"
	columnPort       = "Port"
	columnState      = "State"
	columnStatus     = "Status"
	columnSpeed      = "Speed"
	columnDuplex     = "Duplex"
	columnDesc       = "Description"
)

// The console prints its log lines at any moment and without a line break before them, as an SG2210MP 4.20
// does with "#2026-12-06 07:50:00,[User]/5/Logout the CLI." of the session that left before, so one may
// follow a prompt on its line. Waiting for the prompt alone then times out: at login, the switch counts that
// as a failed login and answers by locking the console for some minutes. promptEnd follows a login prompt:
// the end of its line or the start of a log line; afterCommand follows the prompt after a command: the end of its
// line, after a whole log line if there is one.
const (
	logStart     = `#\d{4}-\d\d-\d\d `
	logText      = logStart + `\d\d:\d\d:\d\d,\[[^\]\n]*\]/\d+/[^\r\n]*`
	promptEnd    = `[ \t\r]*(?:$|` + logStart + `)`
	afterCommand = `[ \t\r]*(?:` + logStart + `[^\n]*)?$`
)

// ErrNoConsole reports a console that refuses every login: telnet without a password set closes at once.
var ErrNoConsole = errors.New("the console does not log in")

var (
	userPrompt     = regexp.MustCompile(`(?im)user(?:name)?:` + promptEnd)
	passwordPrompt = regexp.MustCompile(`(?im)password:` + promptEnd)
	// afterLogin is the first prompt, name> or name#, or the user prompt again after a refused password.
	// Lines may start with a carriage return: some firmware (T2600G-28TS 2.0) ends them with LF CR.
	afterLogin = regexp.MustCompile(`(?m)^\r*([A-Za-z0-9._-]+)[>#]` + promptEnd + `|(?i:user(?:name)?:)` + promptEnd)
	// logLine is a log line of the console, which run leaves out of the output it returns: with its line break when
	// nothing comes before it, since a blank line ends a table.
	logLine = regexp.MustCompile(`(?m)^` + logText + `\n|` + logText)
	// lockedOut is the answer while the console refuses logins after several failures; connections that
	// leave without logging in count as failures too.
	lockedOut = regexp.MustCompile(`(?i)too many login failures`)
	// consoleError is how the console answers a command it refuses, such as "Error: Invalid parameter.".
	consoleError = regexp.MustCompile(`(?m)^\s*(Error:.*|.*Bad command.*)$`)
	// question is a confirmation such as "Save current configuration? (Y/N):".
	question  = regexp.MustCompile(`(?i)[^\n]*[(\[]y/n[)\]][^\n]*$`)
	infoField = regexp.MustCompile(`(?m)^\s*([A-Za-z][A-Za-z ]*?)\s+- (.*?)\s*$`)
	snmpAgent = regexp.MustCompile(`SNMP agent is (enabled|disabled)`)
	portName  = regexp.MustCompile(`^(Gi|Te|Fa)(\d+/\d+/\d+)$`)
	word      = regexp.MustCompile(`\S+`)
	// descriptionText is what the web of these switches takes in a port description; it also travels
	// safely inside quotes on the console.
	descriptionText = regexp.MustCompile(`^[A-Za-z0-9 _.:/@-]*$`)
)

// line is the part of a telnet connection a console session uses; tests replace it.
type line interface {
	Send(text string) error
	Expect(ctx context.Context, pattern *regexp.Regexp, timeout time.Duration) (string, error)
	Close() error
}

// CLI is the console of a switch.
type CLI struct {
	req  *action.Request
	dial func(ctx context.Context) (line, error)
}

// NewCLI returns the console of the switch of req, reached by telnet.
func NewCLI(req *action.Request) *CLI {
	cli := &CLI{req: req, dial: nil}
	cli.dial = cli.telnet

	return cli
}

// Uptime shows the name, model, firmware and running time of show system-info.
func (c *CLI) Uptime(ctx context.Context) error {
	outputs, err := c.show(ctx, "show system-info")
	if err != nil {
		return err
	}

	fields := map[string]string{}
	for _, match := range infoField.FindAllStringSubmatch(outputs[0], -1) {
		fields[match[1]] = match[2]
	}

	if fields["Running Time"] == "" {
		return fmt.Errorf("%w: no running time in show system-info", switches.ErrUnexpected)
	}

	uniform.PrintSystem(c.req, uniform.System{
		Name: fields["System Name"], Model: fields["Hardware Version"], Serial: "",
		Firmware: fields["Software Version"], Uptime: fields["Running Time"],
	})

	return nil
}

// Clock compares the time of show system-time with this host's.
//
// One session reads both: the clock, timed alone, so the login stays out of its margin, and then the zone and
// summer time, which outside the MCP server would cost another login.
func (c *CLI) Clock(ctx context.Context) error {
	return action.Keep(ctx, c.req, consoleSession, c.open, func(session *session) error {
		return switches.ConsoleClockAndRule(ctx, c.req, "", func(ctx context.Context) (string, error) {
			return session.run(ctx, "show system-time", promptTimeout)
		}, func(ctx context.Context) (uniform.Rule, error) {
			return session.rule(ctx)
		})
	})
}

// Interfaces lists the ports: the link and speed of show interface status, the state and description of
// show interface configuration (the status table of the T2600G has no description).
func (c *CLI) Interfaces(ctx context.Context) error {
	outputs, err := c.show(ctx, "show interface status", "show interface configuration")
	if err != nil {
		return err
	}

	ports, err := mergePorts(table(outputs[0]), table(outputs[1]))
	if err != nil {
		return err
	}

	return switches.PrintPorts(ctx, c.req, ports)
}

// SNMP shows the state of the agent and, when asked, enables or disables it and saves.
func (c *CLI) SNMP(ctx context.Context) error {
	state, err := uniform.State(c.req)
	if err != nil {
		return err
	}

	var change []string

	switch state {
	case uniform.StateEnable:
		change = []string{commandConfigure, "snmp-server", commandEnd}
	case uniform.StateDisable:
		change = []string{commandConfigure, "no snmp-server", commandEnd}
	}

	output, err := c.change(ctx, change, "show snmp-server")
	if err != nil {
		return err
	}

	match := snmpAgent.FindStringSubmatch(output)
	if match == nil {
		return fmt.Errorf("%w: no agent state in show snmp-server", switches.ErrUnexpected)
	}

	c.req.Printf("%s: SNMP agent %s", c.req.Name, match[1])

	if state != uniform.StateShow && match[1] != switches.EnabledText(state == uniform.StateEnable) {
		return fmt.Errorf("%w: SNMP is %s after %s", switches.ErrUnexpected, match[1], state)
	}

	return nil
}

// Community adds the read-only community of the configuration when the switch lacks it, and saves.
func (c *CLI) Community(ctx context.Context) error {
	community, err := switches.Community(c.req, communityLength)
	if err != nil {
		return err
	}

	return action.Keep(ctx, c.req, consoleSession, c.open, func(session *session) error {
		output, err := session.run(ctx, showCommunity, promptTimeout)
		if err != nil {
			return err
		}

		switch access := consoleCommunity(output, community); access {
		case switches.ReadOnly:
			c.req.Printf("%s: the community is already there, read-only", c.req.Name)

			return nil
		case "":
		default:
			return fmt.Errorf("%w: the community is there with access %s; nothing touched", switches.ErrUnexpected,
				access)
		}

		err = c.apply(ctx, session, []string{
			commandConfigure, "snmp-server community " + community + " " + switches.ReadOnly, commandEnd,
		})
		if err == nil {
			output, err = session.run(ctx, showCommunity, promptTimeout)
		}

		if err == nil && consoleCommunity(output, community) != switches.ReadOnly {
			err = fmt.Errorf("%w: %s does not list the community read-only after adding it",
				switches.ErrUnexpected, showCommunity)
		}

		if err == nil {
			c.req.Printf("%s: community added, read-only", c.req.Name)
		}

		return err
	})
}

// consoleCommunity is the access show snmp-server community gives community, empty when it lists none of
// that name, and "unknown" when the line names no access.
func consoleCommunity(output, community string) string {
	for _, fields := range communityRows(output) {
		if !slices.Contains(fields, community) {
			continue
		}

		for _, field := range fields {
			if field == switches.ReadOnly || field == "read-write" {
				return field
			}
		}

		return "unknown"
	}

	return ""
}

// communityRows are the words of each line of show snmp-server community. An SG2210P 5.30 wraps a name longer than
// the 16 characters of its column: the rest goes in the next line, under the name, and here is part of it again.
func communityRows(output string) [][]string {
	var rows [][]string

	name := -1

	for line := range strings.Lines(output) {
		words := word.FindAllStringIndex(line, -1)

		if len(rows) > 0 && len(words) > 0 && words[0][0] == name {
			rows[len(rows)-1][1] += line[words[0][0]:words[0][1]]

			continue
		}

		rows = append(rows, strings.Fields(line))
		name = -1

		if len(words) > 1 {
			name = words[1][0]
		}
	}

	return rows
}

// Ports sets the descriptions, saves and shows the ports changed.
func (c *CLI) Ports(ctx context.Context) error {
	change := []string{commandConfigure}

	var wanted [][2]string

	for _, entry := range c.req.Args.Lines(switches.ParamDescriptions) {
		name, text, err := PortDescription(entry)
		if err != nil {
			return err
		}

		match := portName.FindStringSubmatch(name)
		if match == nil {
			return fmt.Errorf("%w: port %q is not one interfaces lists, such as Gi1/0/1", action.ErrArguments, name)
		}

		command := "no description"
		if text != "" {
			command = `description "` + text + `"`
		}

		change = append(change, "interface "+interfaceType(match[1])+" "+match[2], command, commandExit)
		wanted = append(wanted, [2]string{name, text})
	}

	if len(wanted) == 0 {
		return fmt.Errorf("%w: no PORT|text lines", action.ErrArguments)
	}

	output, err := c.change(ctx, append(change, commandEnd), "show interface configuration")
	if err != nil {
		return err
	}

	shown := map[string]string{}
	for _, row := range table(output) {
		shown[row[columnPort]] = row[columnDesc]
	}

	var failed []string

	for _, port := range wanted {
		text, listed := shown[port[0]]
		c.req.Printf("%s: %s: %q", c.req.Name, port[0], text)

		if !listed || text != port[1] {
			failed = append(failed, port[0])
		}
	}

	if len(failed) != 0 {
		return fmt.Errorf("%w: the switch does not show the description given to %s", switches.ErrUnexpected,
			strings.Join(failed, ", "))
	}

	return nil
}

// Reboot asks the switch to reboot, answering no to saving and yes to rebooting, and waits until its web
// answers again on webPort.
func (c *CLI) Reboot(ctx context.Context, webPort string) error {
	session, err := c.open(ctx)
	if err != nil {
		return err
	}

	err = session.reboot(ctx, c.req)

	_ = session.line.Close() //nolint:errcheck // The switch drops the connection as it reboots.

	if err != nil {
		return err
	}

	return switches.WaitBack(ctx, c.req, webPort)
}

// PortDescription parses a PORT|text line of the ports function, with a text the switches take.
func PortDescription(entry string) (string, string, error) {
	name, text, err := switches.Port(entry)
	if err != nil {
		return "", "", err
	}

	if len(text) > descriptionLength || !descriptionText.MatchString(text) {
		return "", "", fmt.Errorf("%w: the description of %s takes up to %d letters, digits, spaces and -@_:/. only",
			action.ErrArguments, name, descriptionLength)
	}

	return name, text, nil
}

// interfaceType is the interface keyword of the short name the tables use.
func interfaceType(short string) string {
	switch short {
	case "Te":
		return "ten-gigabitEthernet"
	case "Fa":
		return "fastEthernet"
	default:
		return "gigabitEthernet"
	}
}

// check logs in to the console, as every console run does, with no command; the caller released any kept
// session, so the login is a new one.
func (c *CLI) check(ctx context.Context) error {
	_, err := c.show(ctx)

	return err
}

//nolint:ireturn // The tests replace the connection.
func (c *CLI) telnet(ctx context.Context) (line, error) {
	conn, err := telnet.Dial(ctx, c.req.Host(), switches.EOL(c.req))
	if err != nil {
		return nil, err
	}

	return conn, nil
}

// show runs the commands and returns their outputs.
func (c *CLI) show(ctx context.Context, commands ...string) ([]string, error) {
	outputs := make([]string, 0, len(commands))

	err := action.Keep(ctx, c.req, consoleSession, c.open, func(session *session) error {
		// A read retried on a new session starts over.
		outputs = outputs[:0]

		for _, command := range commands {
			output, err := session.run(ctx, command, promptTimeout)
			if err != nil {
				return err
			}

			outputs = append(outputs, output)
		}

		return nil
	})
	if err != nil {
		return nil, err
	}

	return outputs, nil
}

// change runs the commands, which must leave the console in the privileged mode where the next run starts,
// saves when there were any and returns the output of show.
func (c *CLI) change(ctx context.Context, commands []string, show string) (string, error) {
	var output string

	err := action.Keep(ctx, c.req, consoleSession, c.open, func(session *session) error {
		err := c.apply(ctx, session, commands)
		if err != nil {
			return err
		}

		output, err = session.run(ctx, show, promptTimeout)

		return err
	})

	return output, err
}

// apply sends commands and, when there are any, saves the startup configuration.
func (c *CLI) apply(ctx context.Context, session *session, commands []string) error {
	for _, command := range commands {
		_, err := session.run(ctx, command, promptTimeout)
		if err != nil {
			return err
		}
	}

	if len(commands) == 0 {
		return nil
	}

	_, err := session.run(ctx, commandSave, copyTimeout)
	if err != nil {
		return fmt.Errorf("save: %w", err)
	}

	c.req.Printf("%s: configuration saved", c.req.Name)

	return nil
}

// session is a console logged in; prompt matches its prompt in every mode, such as name# or
// name(config-if)#.
type session struct {
	line   line
	prompt *regexp.Regexp
}

// open logs in waiting for each prompt, so a refused password ends the session instead of turning the
// commands into more attempts (the switches lock telnet for minutes after several), then enters the
// privileged mode with paging off.
func (c *CLI) open(ctx context.Context) (*session, error) {
	password, err := c.req.Password()
	if err != nil {
		return nil, err
	}

	conn, err := c.dial(ctx)
	if err != nil {
		return nil, err
	}

	logged, err := consoleLogin(ctx, conn, c.req.User(), password)
	if err != nil {
		_ = conn.Close() //nolint:errcheck // The login error is the one to report.

		return nil, err
	}

	for _, command := range []string{"enable", "terminal length 0"} {
		_, err = logged.run(ctx, command, promptTimeout)
		if err != nil {
			logged.close()

			return nil, err
		}
	}

	return logged, nil
}

// tail is the end of text, where a console that does not answer as expected shows what it waits for.
func tail(text string) string {
	runes := []rune(text)

	return string(runes[max(len(runes)-answerLength, 0):])
}

func consoleLogin(ctx context.Context, conn line, user, password string) (*session, error) {
	text, err := conn.Expect(ctx, userPrompt, promptTimeout)
	if err != nil {
		if strings.Contains(text, "none set") {
			return nil, fmt.Errorf("%w: telnet has no password set and refuses every session", ErrNoConsole)
		}

		return nil, fmt.Errorf("console login: %w; it answered %q", err, switches.Brief(tail(text), answerLength))
	}

	err = conn.Send(user)
	if err == nil {
		text, err = conn.Expect(ctx, passwordPrompt, promptTimeout)
	}

	if err == nil {
		err = conn.Send(password)
	}

	if err == nil {
		text, err = conn.Expect(ctx, afterLogin, promptTimeout)
	}

	switch {
	case lockedOut.MatchString(text):
		return nil, fmt.Errorf("%w: the console locks out after failed logins, connections that do not log in "+
			"included; leave port 23 alone for some minutes", switches.ErrBlocked)
	case err != nil:
		return nil, fmt.Errorf("console login: %w; it answered %q", err, switches.Brief(tail(text), answerLength))
	}

	match := afterLogin.FindStringSubmatch(text)
	if len(match) < 2 || match[1] == "" {
		return nil, fmt.Errorf("console: %w", switches.ErrLogin)
	}

	prompt := regexp.MustCompile(`(?m)^\r*` + regexp.QuoteMeta(match[1]) + `(?:\([a-z-]+\))?[>#]` + afterCommand)

	return &session{line: conn, prompt: prompt}, nil
}

// Close logs out; the switch gives no answer to wait for.
func (s *session) Close(context.Context) error {
	s.close()

	return nil
}

// Alive sends an empty line and expects the prompt of the privileged mode, where every run starts: a
// switch that dropped the connection, or a session left in another mode, is not taken again.
func (s *session) Alive(ctx context.Context) bool {
	output, err := s.run(ctx, "", aliveTimeout)
	if err != nil {
		return false
	}

	lines := strings.Split(strings.TrimSpace(output), "\n")
	last := lines[len(lines)-1]

	return strings.HasSuffix(last, "#") && !strings.Contains(last, "(")
}

// run sends command and returns its output up to the next prompt, failing when the console refuses it.
func (s *session) run(ctx context.Context, command string, timeout time.Duration) (string, error) {
	err := s.line.Send(command)
	if err != nil {
		return "", fmt.Errorf("console %q: %w", command, err)
	}

	output, err := s.line.Expect(ctx, s.prompt, timeout)
	output = logLine.ReplaceAllString(strings.ReplaceAll(output, "\r", ""), "")

	if err != nil {
		return output, fmt.Errorf("console %q: %w", command, err)
	}

	err = refusal(output)
	if err != nil {
		return output, fmt.Errorf("console %q: %w", command, err)
	}

	return output, nil
}

// refusal is the error of a command the console refused in output, nil without one.
func refusal(output string) error {
	if text := consoleError.FindString(output); text != "" {
		return fmt.Errorf("%w: %s", switches.ErrUnexpected, strings.TrimSpace(text))
	}

	return nil
}

// Lines of show system-time ntp and show system-time dst, as an SG2210MP 4.20 gives them: "Time zone :
// UTC+01:00", "DST configuration is recurring (Europe)" and "DST offset is 60".
var (
	zoneLine   = regexp.MustCompile(`(?m)^\s*Time zone\s*:\s*(\S+)`)
	dstKind    = regexp.MustCompile(`(?m)^\s*DST configuration is (.+?)\s*$`)
	dstMinutes = regexp.MustCompile(`(?m)^\s*DST offset is (\d+)`)
)

// rule compares the zone and summer time of the console with those the time dialog sets: UTC+01:00 and the
// predefined European summer time, which the console shows as recurring (Europe). A recurring rule set by hand
// with the same dates shows otherwise and counts as different.
func (s *session) rule(ctx context.Context) (uniform.Rule, error) {
	commands := []string{"show system-time ntp", "show system-time dst"}
	outputs := make([]string, 0, len(commands))

	for _, command := range commands {
		output, err := s.run(ctx, command, promptTimeout)
		if err != nil {
			return uniform.Rule{}, err
		}

		outputs = append(outputs, output)
	}

	text := strings.Join(outputs, "\n")

	have := map[string]string{}

	for name, pattern := range map[string]*regexp.Regexp{
		"time zone": zoneLine, "DST configuration": dstKind, "DST offset": dstMinutes,
	} {
		if match := pattern.FindStringSubmatch(text); match != nil {
			have[name] = match[1]
		}
	}

	return uniform.CompareRule(web.Values(
		"time zone", "UTC+01:00", "DST configuration", "recurring (Europe)", "DST offset", "60",
	), have), nil
}

// close logs out: exit leaves the privileged mode and exit again ends the session.
func (s *session) close() {
	for range 2 {
		if s.line.Send(commandExit) != nil {
			break
		}
	}

	_ = s.line.Close() //nolint:errcheck // The switch closes the connection at logout.
}

// reboot sends reboot and answers each question: no to saving, yes to anything else, such as rebooting.
func (s *session) reboot(ctx context.Context, req *action.Request) error {
	err := s.line.Send("reboot")
	if err != nil {
		return fmt.Errorf("console reboot: %w", err)
	}

	confirmed := false

	for range maxQuestions {
		text, expectErr := s.line.Expect(ctx, question, promptTimeout)
		if expectErr != nil {
			if confirmed {
				// The switch went down after the confirmation.
				return nil
			}

			return fmt.Errorf("%w: reboot asked nothing to confirm: %s", switches.ErrUnexpected,
				switches.Brief(strings.ReplaceAll(text, "\r", ""), briefLength))
		}

		asked := strings.TrimSpace(strings.ReplaceAll(question.FindString(text), "\r", ""))

		answer := "Y"
		if strings.Contains(strings.ToLower(asked), "save") {
			answer = "N"
		}

		req.Printf("%s: %s %s (%s)", req.Name, asked, answer, time.Now().Format(time.TimeOnly))

		err = s.line.Send(answer)
		if err != nil {
			return fmt.Errorf("console reboot: %w", err)
		}

		confirmed = confirmed || answer == "Y"
	}

	if !confirmed {
		return fmt.Errorf("%w: reboot asked only about saving", switches.ErrUnexpected)
	}

	return nil
}

// table reads a console table: a header line starting with Port, a line of dashes and a row per port up to
// a blank line. Every column but a last Description holds one word, so a description keeps its spaces.
func table(output string) []map[string]string {
	lines := strings.Split(output, "\n")

	for index, header := range lines {
		// SG2210MP 6.4.2 repeats Status and Speed inside later column names. Splitting
		// those names into words would overwrite the link state and negotiated speed.
		header = strings.Replace(header, "Status cause", "Status-cause", 1)
		header = strings.Replace(header, "RJ45 Module Copper Speed", "RJ45-Module-Copper-Speed", 1)

		columns := strings.Fields(header)
		if len(columns) < 2 || columns[0] != columnPort || index+1 >= len(lines) ||
			!strings.HasPrefix(strings.TrimSpace(lines[index+1]), "----") {
			continue
		}

		var rows []map[string]string

		for _, row := range lines[index+2:] {
			if strings.TrimSpace(row) == "" {
				break
			}

			rows = append(rows, tableRow(columns, row))
		}

		return rows
	}

	return nil
}

func tableRow(columns []string, row string) map[string]string {
	values := make(map[string]string, len(columns))
	rest := row

	for index, column := range columns {
		rest = strings.TrimLeft(rest, " \t")

		if index == len(columns)-1 && column == columnDesc {
			values[column] = strings.TrimSpace(rest)

			break
		}

		word, after, _ := strings.Cut(rest, " ")
		values[column] = strings.TrimSpace(word)
		rest = after
	}

	return values
}

// mergePorts joins the status and configuration tables by port, in the order of the status table.
func mergePorts(status, configuration []map[string]string) ([]uniform.Port, error) {
	if len(status) == 0 {
		return nil, fmt.Errorf("%w: no ports in show interface status", switches.ErrUnexpected)
	}

	settings := make(map[string]map[string]string, len(configuration))
	for _, row := range configuration {
		settings[row[columnPort]] = row
	}

	ports := make([]uniform.Port, 0, len(status))

	for _, row := range status {
		setting := settings[row[columnPort]]

		port := uniform.Port{
			Connection:  map[string]string{"Copper": "copper", "Fiber": "fiber"}[row["Active-Medium"]],
			Name:        row[columnPort],
			Status:      uniform.StatusDown,
			Speed:       "",
			Description: row[columnDesc],
		}
		if description, found := setting[columnDesc]; found {
			port.Description = description
		}

		switch {
		case strings.EqualFold(setting[columnState], "Disable"):
			port.Status = uniform.StatusDisabled
		case row[columnStatus] == statusLinkUp:
			port.Status = uniform.StatusUp
			port.Speed = strings.TrimSpace(row[columnSpeed] + " " + row[columnDuplex])
		}

		ports = append(ports, port)
	}

	return ports, nil
}
