package tplinklegacy

import (
	"context"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/device/uniform"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/device/switches"
	"github.com/inode64/netbrida/internal/sleep"
	"github.com/inode64/netbrida/internal/transport/web"
)

const (
	defaultSyslogLevel = 7
	settlePause        = 5 * time.Second
	uploadTimeout      = 900 * time.Second
	versionPoll        = 20 * time.Second
	glimpse            = 300
	pageLines          = 20
	answerParts        = 5

	descriptionPage = "/userRpm/SystemDescriRpm.htm"
	syslogPage      = "/userRpm/SyslogServerRpm.htm"
	timePage        = "/userRpm/SystemTimeRpm.htm"
	infoPage        = "/userRpm/SystemInfoRpm.htm"
)

// Specs returns the functions of the older TP-Link switches.
func Specs() []*action.Spec {
	family := switches.TPLinkLegacy

	return []*action.Spec{
		switches.InterfacesSpec(family, interfaces),
		switches.UptimeSpec(family, uptime),
		switches.SNMPSpec(family, snmp),
		switches.PortsSpec(family, ports),
		switches.BackupSpec(family, backup),
		switches.RestoreSpec(family, restore),
		switches.RebootSpec(family, reboot),
		switches.ConfigureSpec(family, configure),
		switches.TimeSpec(family, setTime),
		switches.ClockSpec(family, clock),
		switches.FirmwareSpec(family, firmware),
	}
}

// backup downloads the running configuration as the Backup Config button does.
func backup(ctx context.Context, req *action.Request) error {
	return with(ctx, req, func(session *Session) error {
		response, err := session.web.Get(ctx, "/userRpm/Config.cfg",
			web.Query(web.Values("backup", "Backup Config", "_tid_", session.tid)))
		if err != nil {
			return err
		}

		if len(response.Body) == 0 || strings.Contains(strings.ToLower(response.Text()), "<html") {
			return fmt.Errorf("%w: the download is not a configuration: %s", switches.ErrUnexpected,
				switches.Brief(response.Text(), glimpse))
		}

		path, err := uniform.SaveBackup(req, ".cfg", response.Body)
		if err != nil {
			return err
		}

		req.Printf("%s: backup in %s (%d bytes)", req.Name, path, len(response.Body))

		return nil
	})
}

var (
	descriptionInfo = regexp.MustCompile(`gSysInfo = new Array\( *"[^"]*", *"[^"]*", *"[^"]*"`)
	syslogInfo      = regexp.MustCompile(`(bcListInfo = new Array\(|\[) *"[0-9.]+", *\d+, *\d+`)
)

// configure sets the name, keeping location and contact, and sends syslog (server 1) to this host, then
// saves. Level 7 (debug) is the default; 5 suits switches that flood with "learned a new MAC".
func configure(ctx context.Context, req *action.Request) error {
	level := defaultSyslogLevel
	if req.Args.Has("syslog_level") {
		level = req.Args.Int("syslog_level")
	}

	if level < 0 || level > 7 {
		return fmt.Errorf("%w: syslog_level must be 0-7", action.ErrArguments)
	}

	var server string

	if !req.Args.Bool("skip_syslog") {
		var err error

		server, err = req.Server(ctx)
		if err != nil {
			return err
		}
	}

	return with(ctx, req, func(session *Session) error {
		return session.configure(ctx, req, server, level)
	})
}

func (s *Session) configure(ctx context.Context, req *action.Request, server string, level int) error {
	description, err := s.Get(ctx, descriptionPage, nil)
	if err != nil {
		return err
	}

	syslog, err := s.Get(ctx, syslogPage, nil)
	if err != nil {
		return err
	}

	if !strings.Contains(description, `name="sysName"`) || !strings.Contains(syslog, `name="txt_ip"`) ||
		!strings.Contains(syslog, `name="sl_srvstatus"`) {
		return fmt.Errorf("%w: the forms are not the expected ones; nothing touched", switches.ErrUnexpected)
	}

	err = s.setName(ctx, description, req.Args.String("name"))
	if err == nil && server != "" {
		_, err = s.Get(ctx, syslogPage, web.Values("txt_ip", server, "sl_srv_level", strconv.Itoa(level),
			"sl_srvstatus", "2", "chk_1", "1", "submit", "Apply"))
	}

	if err == nil {
		err = s.showName(ctx, req)
	}

	if err == nil {
		syslog, err = s.Get(ctx, syslogPage, nil)
	}

	if err != nil {
		return err
	}

	req.Printf("%s: syslog: %s", req.Name, syslogInfo.FindString(syslog))

	return s.save(ctx, req)
}

// setName applies the system description form with the new name and the location and contact the
// description page shows.
func (s *Session) setName(ctx context.Context, description, name string) error {
	if name == "" {
		return nil
	}

	values := quotedValues(descriptionInfo, description)
	if len(values) < 3 { //nolint:mnd // Name, location and contact.
		return fmt.Errorf("%w: no gSysInfo in the description page", switches.ErrUnexpected)
	}

	_, err := s.Get(ctx, descriptionPage, web.Values("sysName", name, "sysLocation", values[1],
		"sysContact", values[2], "submit", "Apply"))

	return err
}

func (s *Session) showName(ctx context.Context, req *action.Request) error {
	description, err := s.Get(ctx, descriptionPage, nil)
	if err != nil {
		return err
	}

	name := ""
	if values := quotedValues(descriptionInfo, description); len(values) > 0 {
		name = values[0]
	}

	req.Printf("%s: name: %s", req.Name, name)

	return nil
}

func (s *Session) save(ctx context.Context, req *action.Request) error {
	err := s.Save(ctx)
	if err != nil {
		return fmt.Errorf("save: %w", err)
	}

	req.Printf("%s: configuration saved", req.Name)

	return nil
}

var (
	timeSource = regexp.MustCompile(`sIndex=\d`)
	timeInfo   = regexp.MustCompile(`dateTimeInfo = new Array\(([^)]*)`)
	timeShown  = regexp.MustCompile(`sIndex=\d|dateTimeInfo = new Array\([^)]*`)
)

// setTime takes the time by NTP from this host (servers 1 and 2, every 12 hours) with zone 100,
// UTC+01:00, and sets the name if given. Summer time lives in another page, DstConfigRpm.htm, which this
// does not touch.
func setTime(ctx context.Context, req *action.Request) error {
	server, err := req.Server(ctx)
	if err != nil {
		return err
	}

	return with(ctx, req, func(session *Session) error {
		return session.setTime(ctx, req, server)
	})
}

func (s *Session) setTime(ctx context.Context, req *action.Request, server string) error {
	page, err := s.Get(ctx, timePage, nil)
	if err != nil {
		return err
	}

	description, err := s.Get(ctx, descriptionPage, nil)
	if err != nil {
		return err
	}

	if !strings.Contains(page, `name="txt_ntp_1"`) || !strings.Contains(page, `name="slct_time_zone"`) ||
		!strings.Contains(description, `name="sysName"`) {
		return fmt.Errorf("%w: the forms are not the expected ones; nothing touched", switches.ErrUnexpected)
	}

	req.Printf("%s: before: %s", req.Name, shownTime(page))

	// The page also sends the manual date fields: they go with the switch's own values.
	match := timeInfo.FindStringSubmatch(page)
	if match == nil {
		return fmt.Errorf("%w: no dateTimeInfo in the time page", switches.ErrUnexpected)
	}

	date := strings.Split(strings.ReplaceAll(match[1], " ", ""), ",")
	if len(date) < 6 { //nolint:mnd // Month, day, year, hour, minute and second.
		return fmt.Errorf("%w: dateTimeInfo has %d values", switches.ErrUnexpected, len(date))
	}

	_, err = s.Get(ctx, timePage, web.Values("timemode", "1", "byear", date[2], "bmonth", date[0],
		"bday", date[1], "bhour", date[3], "bminute", date[4], "bsecond", date[5], "slct_time_zone", "100",
		"txt_ntp_1", server, "txt_ntp_2", server, "txt_ntp_rate", "12", "t_submit", "Apply"))
	if err == nil {
		err = s.setName(ctx, description, req.Args.String("name"))
	}

	if err == nil {
		err = sleep.For(ctx, settlePause)
	}

	if err == nil {
		page, err = s.Get(ctx, timePage, nil)
	}

	if err != nil {
		return err
	}

	req.Printf("%s: after: %s", req.Name, shownTime(page))

	err = s.showName(ctx, req)
	if err != nil {
		return err
	}

	return s.save(ctx, req)
}

// clock reads the date and time of the time page, the local time of the switch without its zone.
func clock(ctx context.Context, req *action.Request) error {
	return with(ctx, req, func(session *Session) error {
		reading, err := uniform.ReadClock(ctx, func(ctx context.Context) (uniform.Answer, error) {
			page, err := session.Get(ctx, timePage, nil)
			if err != nil {
				return uniform.Answer{}, err
			}

			return PageClock(page)
		})
		if err != nil {
			return err
		}

		uniform.PrintClock(req, &reading)

		return nil
	})
}

// PageClock reads dateTimeInfo of the time page: month, day, year, hour, minute and second first.
func PageClock(page string) (uniform.Answer, error) {
	match := timeInfo.FindStringSubmatch(page)
	if match == nil {
		return uniform.Answer{}, fmt.Errorf("%w: no dateTimeInfo in the time page", switches.ErrUnexpected)
	}

	const dateFields = 6

	values := strings.Split(match[1], ",")
	if len(values) < dateFields {
		return uniform.Answer{}, fmt.Errorf("%w: dateTimeInfo has %d values", switches.ErrUnexpected, len(values))
	}

	fields := make([]int, dateFields)
	for position := range fields {
		fields[position] = clockField(values[position])
	}

	value, ok := uniform.Date(fields[2], fields[0], fields[1], fields[3], fields[4], fields[5], uniform.HostZone())
	if !ok {
		return uniform.Answer{}, fmt.Errorf("%w: dateTimeInfo %s is not a date", switches.ErrUnexpected, match[1])
	}

	return uniform.Answer{
		Time: value, Shown: "dateTimeInfo " + strings.Join(values[:dateFields], ","), Note: "", Zoned: false,
	}, nil
}

// clockField reads one number of dateTimeInfo, which may be quoted; -1 when it is not a number.
func clockField(text string) int {
	number, err := strconv.Atoi(strings.Trim(strings.TrimSpace(text), `"'`))
	if err != nil {
		return -1
	}

	return number
}

// shownTime is the time source (sIndex: 0 manual, 1 NTP, 2 PC) and dateTimeInfo: month, day, year, hour,
// minute, second, zone, NTP 1, NTP 2, interval and weekday.
func shownTime(page string) string {
	matches := timeShown.FindAllString(page, -1)
	parts := make([]string, 0, len(matches))

	for _, match := range matches {
		match = strings.ReplaceAll(match, " ", "")
		if !timeSource.MatchString(match) {
			_, match, _ = strings.Cut(match, "(")
		}

		parts = append(parts, match)
	}

	return strings.Join(parts, " ")
}

var (
	systemInfo = regexp.MustCompile(`gSysInfo = new Array\( *"[^"]*", *"[^"]*", *"[^"]*", *"[^"]*"`)
	answer     = regexp.MustCompile(`var [A-Za-z_]+ *= *[^;]{0,80}|alert\([^)]{0,120}\)|` +
		`[A-Z][a-z][^<>]{10,100}(success|fail|reboot|Upgrade)[^<>]{0,60}`)
	nextLocation = regexp.MustCompile(`nextLocation = new Array\( *"([A-Za-z0-9_.]+)"`)
	pageLine     = regexp.MustCompile(`(?i)var |location|setTimeout|htm|success|fail|reboot`)
)

// firmware uploads the image as the Upgrade button does, only when the hardware string matches exactly,
// and waits for the version to change: writing and rebooting takes minutes and ping barely drops. Take a
// backup first: going from 2.1.2 to 2.1.7 reset a TL-SG3216 to factory settings.
func firmware(ctx context.Context, req *action.Request) error {
	hardware, err := switches.Required(req, "hardware")
	if err != nil {
		return err
	}

	conn, err := switches.Open(ctx, req, Family())
	if err != nil {
		return err
	}

	session, isLegacy := conn.Session.(*Session)
	if !isLegacy {
		return fmt.Errorf("%w: not a TP-Link legacy session", switches.ErrUnexpected)
	}

	before, err := session.info(ctx)
	if err == nil && !strings.HasPrefix(before, hardware+"|") {
		err = fmt.Errorf("%w: the hardware is %q, not %q; not upgrading", switches.ErrUnexpected,
			strings.Split(before, "|")[0], hardware)
	}

	if err != nil {
		_ = conn.Close(ctx) //nolint:errcheck // The check error is the one to report.

		return err
	}

	req.Printf("%s: before: %s", req.Name, before)

	// The session is left open: the switch is writing the image, and it ends with the reboot.
	err = session.upload(ctx, req, req.Args.String("image"))
	if err != nil {
		return err
	}

	return waitVersion(ctx, req, before)
}

// info is hardware|firmware|fourth field of the system information page.
func (s *Session) info(ctx context.Context) (string, error) {
	page, err := s.Get(ctx, infoPage, nil)
	if err != nil {
		return "", err
	}

	values := quotedValues(systemInfo, page)
	if len(values) < 4 { //nolint:mnd // The fields shown.
		return "", fmt.Errorf("%w: no gSysInfo in the system information page", switches.ErrUnexpected)
	}

	return values[0] + "|" + values[1] + "|" + values[3], nil
}

// upload posts the image and, when the answer points to a next page, loads it in the same session as the
// browser does: on some firmware (TL-SG3210 1.9.11) that page is the one that writes and reboots.
func (s *Session) upload(ctx context.Context, req *action.Request, image string) error {
	req.Printf("%s: uploading %s (%s)", req.Name, image, time.Now().Format(time.TimeOnly))

	response, err := s.web.PostMultipart(ctx, "/userRpm/FirmwareAdRpm.htm?_tid_="+s.tid, []web.Part{
		{Name: "filename", Value: "", Path: image, File: "", Data: nil},
		{Name: "_tid_", Value: s.tid, Path: "", File: "", Data: nil},
		{Name: "submit", Value: "Upgrade", Path: "", File: "", Data: nil},
	}, web.Timeout(uploadTimeout))
	if err != nil {
		return err
	}

	page := switches.OneLine(response.Text())
	parts := answer.FindAllString(page, answerParts)
	req.Printf("%s: answer (%s): %s", req.Name, time.Now().Format(time.TimeOnly), strings.Join(parts, " "))

	match := nextLocation.FindStringSubmatch(page)
	if match == nil {
		return nil
	}

	req.Printf("%s: loading %s (%s)", req.Name, match[1], time.Now().Format(time.TimeOnly))

	next, err := s.web.Get(ctx, "/userRpm/"+match[1]+"?_tid_="+s.tid, web.Timeout(uploadTimeout))
	if err != nil {
		// The switch may drop the connection as it starts writing; the version tells.
		req.Printf("%s: %s: %v", req.Name, match[1], err)

		return nil
	}

	printLines(req, next.Text())

	return nil
}

// printLines shows the lines of a page that tell what the switch is doing, such as its scripts' variables,
// redirections and messages.
func printLines(req *action.Request, page string) {
	shown := 0

	for line := range strings.SplitSeq(strings.ReplaceAll(page, "\r", ""), "\n") {
		if shown < pageLines && strings.TrimSpace(line) != "" && pageLine.MatchString(line) {
			req.Printf("    %s", switches.Brief(strings.TrimSpace(line), glimpse))

			shown++
		}
	}
}

// waitVersion logs in every 20 seconds until the system information changes, then shows it with the
// syslog server.
func waitVersion(ctx context.Context, req *action.Request, before string) error {
	start := time.Now()

	for {
		if time.Since(start) > uploadTimeout {
			return fmt.Errorf("%w: the version did not change in %s", switches.ErrUnexpected, uploadTimeout)
		}

		err := sleep.For(ctx, versionPoll)
		if err != nil {
			return err
		}

		var now, syslog string

		// Errors are expected while the switch writes and reboots: the loop retries.
		_ = with(ctx, req, func(session *Session) error { //nolint:errcheck // See above.
			now, syslog = session.status(ctx)

			return nil
		})

		if now != "" && now != before {
			req.Printf("%s: new version after %s", req.Name, time.Since(start).Round(time.Second))
			req.Printf("%s: after: %s", req.Name, now)
			req.Printf("%s: syslog: %s", req.Name, syslog)

			return nil
		}
	}
}

// status returns the system information and the syslog server, empty when unreadable.
func (s *Session) status(ctx context.Context) (string, string) {
	now, err := s.info(ctx)
	if err != nil {
		return "", ""
	}

	syslog, err := s.Get(ctx, syslogPage, nil)
	if err != nil {
		return now, ""
	}

	return now, syslogInfo.FindString(syslog)
}
