package apcnmc

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/passwd"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/sleep"
)

const (
	consoleNote = " The card is reached by SSH when it offers it, else by telnet."
	filesNote   = " The file is config.ini, copied by FTP when the card offers it, else by SCP."
)

var (
	// field reads "Label: value" lines of the system, about and upsabout pages.
	field = regexp.MustCompile(`(?m)^[ \t]*([A-Za-z][A-Za-z #]*?):[ \t]*(.*?)[ \t]*$`)
	// consoleWord is what a user name or password may hold to travel as one console argument.
	consoleWord = regexp.MustCompile(`^[A-Za-z0-9._,:;=+@#%^*~!?-]{1,64}$`)
	snmpState   = regexp.MustCompile(`(?m)^[ \t]*SNMPv1:[ \t]*(\S+)`)
	// cardUptime is the Up Time of the system page.
	cardUptime = regexp.MustCompile(`Up Time:\s*(\d+) Days? (\d+) Hours? (\d+) Minutes?`)
	// iniSection is a section header of config.ini, such as "[NetworkTCP/IP]".
	iniSection = regexp.MustCompile(`(?m)^\[[^\]\r\n]+\]\s*$`)
)

func uniformSpecs() []*action.Spec {
	return []*action.Spec{
		uniform.CheckSpec(config.KindUPS, families(), " APC cards: the console (default)."+consoleNote,
			func(ctx context.Context, req *action.Request) error { return newCard(req).check(ctx) }),
		uniform.UptimeSpec(
			config.KindUPS,
			families(),
			consoleNote,
			func(ctx context.Context, req *action.Request) error {
				return newCard(req).uptime(ctx)
			},
		),
		passwd.Spec(config.KindUPS, families(), func(ctx context.Context, req *action.Request) error {
			return passwd.Change(ctx, req, &nmcDevice{card: newCard(req)})
		}),
		uniform.SNMPSpec(config.KindUPS, families(), " It is the SNMPv1 agent; SNMPv3 is left as it is."+consoleNote,
			func(ctx context.Context, req *action.Request) error { return newCard(req).snmp(ctx) }),
		uniform.ClockSpec(config.KindUPS, families(), " APC: the date command of the console, read in the date "+
			"format the card declares."+consoleNote, func(ctx context.Context, req *action.Request) error {
			return newCard(req).clock(ctx)
		}),
		uniform.RebootSpec(config.KindUPS, families(), " It restarts only the network management card: the UPS "+
			"keeps powering its load."+consoleNote, func(ctx context.Context, req *action.Request) error {
			return newCard(req).reboot(ctx)
		}),
		uniform.BackupSpec(config.KindUPS, families(), filesNote, func(ctx context.Context, req *action.Request) error {
			return newCard(req).backup(ctx)
		}),
		uniform.RestoreSpec(config.KindUPS, families(), filesNote+" The card applies the settings as it receives "+
			"the file and records the outcome in its event log.", func(ctx context.Context, req *action.Request) error {
			return newCard(req).restore(ctx)
		}),
	}
}

// check logs in to the console and out; the web of the card is not one netbrida manages.
func (c *card) check(ctx context.Context) error {
	via, err := uniform.CheckVia(c.req, uniform.ViaConsole)
	if err != nil {
		return err
	}

	if via != uniform.ViaConsole {
		return uniform.NoCheck(c.req, via)
	}

	_, err = c.run(ctx)
	if err != nil {
		return err
	}

	c.req.Printf("%s (%s): console login as %s accepted", c.req.Name, c.req.Family, c.req.User())

	return nil
}

func (c *card) run(ctx context.Context, commands ...string) (string, error) {
	password, err := c.req.Password()
	if err != nil {
		return "", err
	}

	return c.console(ctx, password, commands)
}

// dateLayouts are the date formats the card offers, as the date page names them, in Go layouts.
func dateLayouts() map[string]string {
	return map[string]string{
		"mm/dd/yyyy": "01/02/2006", "dd.mm.yyyy": "02.01.2006", "mmm-dd-yy": "Jan-02-06",
		"dd-mmm-yy": "02-Jan-06", "yyyy-mm-dd": "2006-01-02",
	}
}

func (c *card) clock(ctx context.Context) error {
	reading, err := uniform.ReadClock(ctx, func(ctx context.Context) (uniform.Answer, error) {
		transcript, err := c.run(ctx, commandDate)
		if err != nil {
			return uniform.Answer{}, err
		}

		return cardClock(transcript)
	})
	if err != nil {
		return err
	}

	uniform.PrintClock(c.req, &reading)

	return nil
}

// cardClock reads the Date, Time, Format and Time Zone lines of the date page. A format the card does not
// name, or one this package does not know, leaves the date to the generic reader.
func cardClock(transcript string) (uniform.Answer, error) {
	// The page starts at the date command: the login banner before it has a date of its own.
	if index := strings.LastIndex(transcript, commandDate+"\n"); index >= 0 {
		transcript = transcript[index+len(commandDate)+1:]
	}

	fields := map[string]string{}
	for _, match := range field.FindAllStringSubmatch(transcript, -1) {
		if _, seen := fields[match[1]]; !seen {
			fields[match[1]] = match[2]
		}
	}

	if fields["Date"] == "" || fields["Time"] == "" {
		return uniform.FindClock(transcript, time.Now())
	}

	text := fields["Date"] + " " + fields["Time"]

	layout, known := dateLayouts()[strings.ToLower(fields["Format"])]
	if !known {
		return uniform.FindClock(text, time.Now())
	}

	value, err := time.ParseInLocation(layout+" 15:04:05", text, uniform.HostZone())
	if err != nil {
		return uniform.Answer{}, fmt.Errorf("%w: date %q in format %s", errUnexpected, text, fields["Format"])
	}

	reading := uniform.Answer{Time: value, Shown: text + " (" + fields["Format"] + ")", Note: "", Zoned: false}

	zone, err := time.Parse("-07:00", fields["Time Zone"])
	if err == nil {
		_, offset := zone.Zone()
		reading.Time = time.Date(value.Year(), value.Month(), value.Day(), value.Hour(), value.Minute(),
			value.Second(), 0, time.FixedZone("", offset))
		reading.Zoned = true
		reading.Shown += " UTC" + fields["Time Zone"]
	}

	return reading, nil
}

func (c *card) uptime(ctx context.Context) error {
	transcript, err := c.run(ctx, commandSystem, "about", "upsabout")
	if err != nil {
		return err
	}

	// The pages start at the system command: the login banner before it has fields of its own.
	if index := strings.Index(transcript, commandSystem+"\n"); index >= 0 {
		transcript = transcript[index:]
	}

	pages := map[string]string{}
	for _, match := range field.FindAllStringSubmatch(transcript, -1) {
		if _, seen := pages[match[1]]; !seen {
			pages[match[1]] = match[2]
		}
	}

	if pages["Up Time"] == "" {
		return fmt.Errorf("%w: no uptime on the system page: %s", errUnexpected,
			lastLines(transcript, 5)) //nolint:mnd // Enough to see where the console stopped.
	}

	model := pages["Model"]
	if card := pages["Model Number"]; card != "" {
		model = strings.TrimSpace(model + " (card " + card + ")")
	}

	uniform.PrintSystem(c.req, uniform.System{
		Name: pages["Name"], Model: model, Serial: "", Uptime: pages["Up Time"],
		Firmware: strings.TrimSpace(pages["AOS"] + " " + pages["App"]),
	})

	return nil
}

func (c *card) snmp(ctx context.Context) error {
	state, err := uniform.State(c.req)
	if err != nil {
		return err
	}

	commands := []string{commandSNMP}
	if state != uniform.StateShow {
		commands = []string{commandSNMP + " -S " + state, commandSNMP}
	}

	transcript, err := c.run(ctx, commands...)
	if err != nil {
		return err
	}

	code := ""

	if state != uniform.StateShow {
		code, err = result(transcript, commands[0])
		if err != nil {
			return err
		}
	}

	// Only the state and the access types: the summary also lists the communities.
	shown := transcript
	if index := strings.LastIndex(transcript, commandSNMP+"\n"); index >= 0 {
		shown = transcript[index:]
	}

	status := snmpState.FindStringSubmatch(shown)
	if status == nil {
		return fmt.Errorf("%w: no SNMPv1 state in the answer", errUnexpected)
	}

	c.req.Printf("%s: SNMPv1 %s", c.req.Name, status[1])

	for _, access := range accessControls(shown) {
		c.req.Printf("  access %s", access)
	}

	if code == codeReboot {
		c.req.Printf("%s: the card applies the change after a reboot of the network card", c.req.Name)
	}

	// E002 means the change waits for a reboot of the card, so the agent may still show the old state.
	if state != uniform.StateShow && code != codeReboot && status[1] != state+"d" {
		return fmt.Errorf("%w: SNMPv1 is %s after %s", errUnexpected, status[1], state)
	}

	return nil
}

// accessControls summarizes the access control entries of the snmp page without their communities.
func accessControls(page string) []string {
	var entries []string

	number, kind := "", ""

	for _, match := range field.FindAllStringSubmatch(page, -1) {
		switch match[1] {
		case "Access Control #":
			number = match[2]
		case "Access Type":
			kind = match[2]
		case "Address":
			if number != "" {
				entries = append(entries, number+": "+kind+" from "+match[2])
			}

			number, kind = "", ""
		}
	}

	return entries
}

func (c *card) reboot(ctx context.Context) error {
	// The card may close the session as it restarts, before answering or showing the prompt again.
	transcript, err := c.run(ctx, commandReboot)
	if err != nil && !errors.Is(err, errSession) {
		return err
	}

	code, codeErr := result(transcript, commandReboot)
	if code != "" && codeErr != nil {
		return codeErr
	}

	c.req.Printf("%s: rebooting the network management card (%s)", c.req.Name, time.Now().Format(time.TimeOnly))

	return c.waitBack(ctx)
}

// waitBack waits until the console accepts a login again and shows an uptime that began after the reboot,
// so that the card has really restarted.
func (c *card) waitBack(ctx context.Context) error {
	start := time.Now()

	err := sleep.For(ctx, c.firstPause)

	for err == nil {
		transcript, loginErr := c.run(ctx, commandSystem)
		if loginErr == nil {
			loginErr = restarted(transcript, time.Since(start))
		}

		if loginErr == nil {
			c.req.Printf("%s: answers after %s", c.req.Name, time.Since(start).Round(time.Second))

			return nil
		}

		if errors.Is(loginErr, errRefused) {
			return loginErr
		}

		if time.Since(start) > c.limit {
			return fmt.Errorf("%w: %s has not restarted after %s: %w", errUnexpected, c.req.Name, c.limit, loginErr)
		}

		err = sleep.For(ctx, c.retry)
	}

	return err
}

// restarted checks that the Up Time of the system page, such as "0 Days 0 Hours 2 Minutes", is no longer
// than waited plus the minute the card rounds it to. A page without it passes: the card answered.
func restarted(transcript string, waited time.Duration) error {
	match := cardUptime.FindStringSubmatch(transcript)
	if match == nil {
		return nil
	}

	var uptime time.Duration

	for index, unit := range []time.Duration{24 * time.Hour, time.Hour, time.Minute} {
		value, err := strconv.Atoi(match[index+1])
		if err != nil {
			return fmt.Errorf("%w: uptime %q", errUnexpected, match[0])
		}

		uptime += time.Duration(value) * unit
	}

	if uptime > waited+time.Minute {
		return fmt.Errorf("%w: still up for %s", errUnexpected, strings.TrimSpace(match[0]))
	}

	return nil
}

func (c *card) backup(ctx context.Context) error {
	files, err := c.files(ctx)
	if err != nil {
		return err
	}

	data, err := files.Get(ctx, configINI)
	if err != nil {
		return err
	}

	err = checkINI(data)
	if err != nil {
		return err
	}

	path, err := uniform.SaveBackup(c.req, "-"+configINI, data)
	if err != nil {
		return err
	}

	c.req.Printf("%s: %s by %s -> %s (%d bytes)", c.req.Name, configINI, files.Name(), path, len(data))

	return nil
}

func (c *card) restore(ctx context.Context) error {
	data, err := uniform.ReadRestore(c.req)
	if err != nil {
		return err
	}

	err = checkINI(data)
	if err != nil {
		return fmt.Errorf("%w: %w", action.ErrArguments, err)
	}

	files, err := c.files(ctx)
	if err != nil {
		return err
	}

	err = files.Put(ctx, configINI, data)
	if errors.Is(err, errLogout) {
		// The card confirmed the copy and applies it at once, which may drop the connection.
		c.req.Printf("%s: %v", c.req.Name, err)
	} else if err != nil {
		return err
	}

	c.req.Printf("%s: %s (%d bytes) -> %s by %s; the card applies it now and records the outcome in its "+
		"event log", c.req.Name, c.req.Args.String(uniform.ParamFile), len(data), configINI, files.Name())

	return nil
}

// checkINI refuses what is not a config.ini of a card, such as an error page or an empty answer.
func checkINI(data []byte) error {
	text := string(data)
	if strings.HasPrefix(strings.TrimSpace(text), "<") || !iniSection.MatchString(text) {
		return fmt.Errorf("%w: not a config.ini of the card", errUnexpected)
	}

	return nil
}

// nmcDevice changes the password of the configured user on the console. The card stores the change at
// once, so Save has nothing to do.
type nmcDevice struct{ card *card }

//nolint:ireturn // passwd.Change works with any device type.
func (d *nmcDevice) Login(ctx context.Context, password string) (passwd.Session, error) {
	transcript, err := d.card.console(ctx, password, []string{"whoami"})
	if err == nil {
		_, err = result(transcript, "whoami")
	}

	if err != nil {
		return nil, err
	}

	return &nmcSession{card: d.card, password: password}, nil
}

func (*nmcDevice) Refused(err error) bool { return errors.Is(err, errRefused) }

type nmcSession struct {
	card     *card
	password string
}

func (s *nmcSession) Change(ctx context.Context, user, current, next string) error {
	for _, word := range []string{user, current, next} {
		if !consoleWord.MatchString(word) {
			return fmt.Errorf("%w: the user and the passwords must be 1 to 64 letters, digits or "+
				"._,:;=+@#%%^*~!?- to travel on the console", action.ErrArguments)
		}
	}

	// The answer is looked for after the start of the command: a long line may wrap where the passwords are.
	echo := "user -n " + user

	transcript, err := s.card.console(ctx, s.password, []string{echo + " -cp " + current + " -pw " + next})

	// A card may end the session of a user whose password changed; its answer code is what counts.
	code, codeErr := result(transcript, echo)
	if code == "" && err != nil {
		return err
	}

	return codeErr
}

func (*nmcSession) Save(context.Context) error { return nil }

func (*nmcSession) Close(context.Context) error { return nil }
