package tplinklegacy

import (
	"bytes"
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
	// configMark starts a configuration: its first line is the mark and the model of the switch.
	configMark  = "!"
	pageLines   = 20
	answerParts = 5
	// ntpHours is how often, in hours, the switch asks the NTP server, and the shortest it takes. Between two
	// requests its clock runs alone: a TL-SG5428 lost 7 seconds an hour, over a minute with 12 hours.
	ntpHours = "1"

	descriptionPage = "/userRpm/SystemDescriRpm.htm"
	syslogPage      = "/userRpm/SyslogServerRpm.htm"
	timePage        = "/userRpm/SystemTimeRpm.htm"
	summerPage      = "/userRpm/DstConfigRpm.htm"
	infoPage        = "/userRpm/SystemInfoRpm.htm"
)

// Specs returns the functions of the older TP-Link switches.
func Specs() []*action.Spec {
	family := switches.TPLinkLegacy

	return []*action.Spec{
		switches.InterfacesSpec(family, interfaces),
		switches.UptimeSpec(family, uptime),
		switches.SNMPSpec(family, snmp),
		switches.CommunitySpec(family, community),
		switches.PortsSpec(family, ports),
		switches.PortStateSpec(family, portState),
		switches.BackupSpec(family, backup),
		switches.RestoreSpec(family, restore),
		switches.RebootSpec(family, reboot),
		switches.ConfigureSpec(family, configure),
		switches.TimeSpec(family, setTime),
		switches.ClockSpec(family, clock),
		switches.FirmwareSpec(family, firmware),
	}
}

// isConfiguration tells whether data is a configuration as these switches write it. A switch whose web lacks
// the page of the backup answers with an error page of its own that is not HTML, so no check of what a
// download is not tells it from a configuration.
func isConfiguration(data []byte) bool {
	return bytes.HasPrefix(bytes.TrimSpace(data), []byte(configMark))
}

// download asks for the configuration as the Backup Config button does. The T2600G has no Config.cfg:
// the button of its backup page asks for the file of a unit.
func (s *Session) download(ctx context.Context) (*web.Response, error) {
	response, err := s.web.Get(ctx, "/userRpm/Config.cfg",
		web.Query(web.Values("backup", "Backup Config", tidField, s.tid)))
	if err != nil || response.Success() && isConfiguration(response.Body) {
		return response, err
	}

	page, err := s.Get(ctx, unitBackupPage, nil)
	if err != nil {
		return nil, err
	}

	unit := unitValue.FindStringSubmatch(page)
	if unit == nil {
		return response, nil
	}

	return s.web.Get(ctx, "/userRpm/Config_"+unit[1]+".cfg", web.Query(web.Values("unit", unit[1], tidField, s.tid)))
}

// backup downloads the configuration and saves it.
func backup(ctx context.Context, req *action.Request) error {
	return with(ctx, req, func(session *Session) error {
		response, err := session.download(ctx)
		if err != nil {
			return err
		}

		if !response.Success() || !isConfiguration(response.Body) {
			return fmt.Errorf("%w: the switch answered HTTP %d and no configuration, which starts with %s and its "+
				"model; nothing saved: %s", switches.ErrUnexpected, response.Status, configMark,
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
	server, level, err := switches.SyslogSettings(ctx, req, defaultSyslogLevel)
	if err != nil {
		return err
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

	err = s.setName(ctx, description, req.Args.String(switches.ParamName))
	if err == nil && server != "" {
		_, err = s.Get(ctx, syslogPage, web.Values("txt_ip", server, "sl_srv_level", strconv.Itoa(level),
			"sl_srvstatus", "2", "chk_1", "1", "submit", "Apply"))
	}

	if err == nil {
		err = s.checkName(ctx, req)
	}

	if err == nil {
		syslog, err = s.Get(ctx, syslogPage, nil)
	}

	if err != nil {
		return err
	}

	shown := syslogInfo.FindString(syslog)
	req.Printf("%s: syslog: %s", req.Name, shown)

	if server != "" && shown != "" && !strings.Contains(shown, `"`+server+`"`) {
		return fmt.Errorf("%w: the switch did not take the syslog server %s, not saved", switches.ErrUnexpected, server)
	}

	return switches.SaveConfiguration(ctx, req, s)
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

// checkName shows the name the switch has now, and fails when it is not the one asked for.
func (s *Session) checkName(ctx context.Context, req *action.Request) error {
	description, err := s.Get(ctx, descriptionPage, nil)
	if err != nil {
		return err
	}

	name := ""
	if values := quotedValues(descriptionInfo, description); len(values) > 0 {
		name = values[0]
	}

	req.Printf("%s: name: %s", req.Name, name)

	if asked := req.Args.String(switches.ParamName); asked != "" && name != asked {
		return fmt.Errorf("%w: the switch did not take the name %s, not saved", switches.ErrUnexpected, asked)
	}

	return nil
}

var (
	timeSource = regexp.MustCompile(`sIndex=\d`)
	// timeInfo, timeShown and summerInfo take the array either way the firmware writes it: new Array(...) or, on
	// the T2600G, [...].
	timeInfo   = regexp.MustCompile(`dateTimeInfo = (?:new Array\(([^)]*)|\[([^\]]*))`)
	timeShown  = regexp.MustCompile(`sIndex=\d|dateTimeInfo = (?:new Array\([^)]*|\[[^\]]*)`)
	summerInfo = regexp.MustCompile(`dstCfgInfo = (?:new Array\(([^)]*)|\[([^\]]*))`)
	// ntpServer is the first address in dateTimeInfo, the one of NTP server 1.
	ntpServer = regexp.MustCompile(`\b\d+\.\d+\.\d+\.\d+\b`)
)

// Fields of dateTimeInfo, as a timeLayout places them.
const (
	fieldYear = iota
	fieldMonth
	fieldDay
	fieldHour
	fieldMinute
	fieldSecond
	// fieldZone follows the date and time, which both layouts write as their first six values.
	fieldZone
	fieldInterval
)

// timeLayout is the position of each field in dateTimeInfo.
type timeLayout [fieldInterval + 1]int

// layoutOf is the timeLayout of dateTimeInfo: new Array(month, day, year, hour, minute, second, zone, NTP 1,
// NTP 2, interval, weekday) on the firmware of 2015 and, on the T2600G, [year, month, day, hour, minute,
// second, weekday, zone, NTP 1, NTP 2, interval].
func layoutOf(bracket bool) timeLayout {
	if bracket {
		return timeLayout{0, 1, 2, 3, 4, 5, 7, 10}
	}

	return timeLayout{2, 0, 1, 3, 4, 5, 6, 9}
}

// timeArray reads dateTimeInfo of the time page: its values, in the page's order, and its layout.
func timeArray(page string) ([]string, timeLayout, error) {
	match := timeInfo.FindStringSubmatch(page)
	if match == nil {
		return nil, timeLayout{}, fmt.Errorf("%w: no dateTimeInfo in the time page", switches.ErrUnexpected)
	}

	bracket := match[2] != ""

	values := splitArray(match[1])
	if bracket {
		values = splitArray(match[2])
	}

	if len(values) < fieldZone {
		return nil, timeLayout{}, fmt.Errorf("%w: dateTimeInfo has %d values", switches.ErrUnexpected, len(values))
	}

	return values, layoutOf(bracket), nil
}

// summerTime is what the summer time page sends to follow the European rule it predefines: on, predefined
// mode, Europe. The fields of the other modes are disabled in that mode, so the browser does not send them.
func summerTime() web.Form {
	return web.Values("sl_dst_status", "1", "dstmode", "1", "dst_pre_mode", "3")
}

// zoneRule is the time zone and summer time setTime gives, by the fields that set them.
func zoneRule() web.Form {
	return append(web.Values("slct_time_zone", "100"), summerTime()...)
}

// europeanPage tells whether page is the summer time page whose predefined rule 3 is Europe's.
func europeanPage(page string) bool {
	return strings.Contains(page, `name="sl_dst_status"`) && strings.Contains(page, `id="t_dst_pre_mode3">Europe<`) &&
		summerInfo.MatchString(page)
}

// setTime takes the time by NTP from this host (servers 1 and 2, every ntpHours) with zone 100,
// UTC+01:00, follows the European summer time rule the switch predefines, and sets the name if given.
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

	summer, err := s.Get(ctx, summerPage, nil)
	if err != nil {
		return err
	}

	req.Printf("%s: before: %s%s", req.Name, shownTime(page), shownSummer(summer))

	// The page also sends the manual date fields: they go with the switch's own values.
	values, layout, err := timeArray(page)
	if err != nil {
		return err
	}

	date := func(field int) string { return values[layout[field]] }

	_, err = s.Get(ctx, timePage, web.Values("timemode", "1", "byear", date(fieldYear), "bmonth",
		date(fieldMonth), "bday", date(fieldDay), "bhour", date(fieldHour), "bminute", date(fieldMinute),
		"bsecond", date(fieldSecond), "slct_time_zone", "100",
		"txt_ntp_1", server, "txt_ntp_2", server, "txt_ntp_rate", ntpHours, "t_submit", "Apply"))
	if err == nil {
		err = s.setSummerTime(ctx, req, summer)
	}

	if err == nil {
		err = s.setName(ctx, description, req.Args.String(switches.ParamName))
	}

	if err == nil {
		err = s.checkTime(ctx, req, server)
	}

	if err == nil {
		err = s.checkName(ctx, req)
	}

	if err != nil {
		return err
	}

	return switches.SaveConfiguration(ctx, req, s)
}

// checkTime waits for the switch to apply the time, shows the time and summer time pages again and fails when the
// switch kept another zone, rule, NTP server or interval.
func (s *Session) checkTime(ctx context.Context, req *action.Request, server string) error {
	err := sleep.For(ctx, settlePause)
	if err != nil {
		return err
	}

	page, err := s.Get(ctx, timePage, nil)
	if err != nil {
		return err
	}

	summer, err := s.Get(ctx, summerPage, nil)
	if err != nil {
		return err
	}

	req.Printf("%s: after: %s%s", req.Name, shownTime(page), shownSummer(summer))

	want := zoneRule()
	if !europeanPage(summer) {
		want = want[:1] // setSummerTime left the rule alone: only the zone was asked for.
	}

	rule, err := compareRule(want, page, summer)
	if err != nil {
		return err
	}

	if len(rule.Differs) > 0 {
		return fmt.Errorf("%w: the switch did not take the time zone, not saved: %s", switches.ErrUnexpected,
			strings.Join(rule.Differs, "; "))
	}

	if kept := ntpServer.FindString(shownTime(page)); kept != "" && kept != server {
		return fmt.Errorf("%w: the switch kept the NTP server %s, not saved", switches.ErrUnexpected, kept)
	}

	if kept := ntpInterval(page); kept != "" && kept != ntpHours {
		return fmt.Errorf("%w: the switch kept asking NTP every %s hours, not saved", switches.ErrUnexpected, kept)
	}

	return nil
}

// ntpInterval is the hours between NTP requests in dateTimeInfo of the time page, empty when it does not tell them.
func ntpInterval(page string) string {
	values, layout, err := timeArray(page)
	if err != nil || len(values) <= layout[fieldInterval] {
		return ""
	}

	return values[layout[fieldInterval]]
}

// setSummerTime applies summerTime when page, the summer time page as it was, is the expected one; a page
// that is not is left as it is.
func (s *Session) setSummerTime(ctx context.Context, req *action.Request, page string) error {
	if !europeanPage(page) {
		req.Printf("%s: summer time: the summer time page is not the expected one; left as it is", req.Name)

		return nil
	}

	_, err := s.Get(ctx, summerPage, append(summerTime(), web.Values("t_submit", "Apply")...))

	return err
}

// shownSummer is the state, mode and predefined rule of summer time that dstCfgInfo starts with, to follow
// the time page.
func shownSummer(page string) string {
	values := arrayValues(summerInfo, page)
	if len(values) < len(summerTime()) {
		return ""
	}

	return " dstCfgInfo=" + strings.Join(values[:len(summerTime())], ",")
}

// clock reads the date and time of the time page, the local time of the switch without its zone, and then
// compares its time zone and summer time with those setTime gives. The T2600G is read here too, not through
// its console as its other functions are: the console shows its predefined European summer time only as
// recurring, the same as a rule set by hand.
func clock(ctx context.Context, req *action.Request) error {
	return with(ctx, req, func(session *Session) error {
		var page string

		reading, err := uniform.ReadClock(ctx, func(ctx context.Context) (uniform.Answer, error) {
			var err error

			page, err = session.Get(ctx, timePage, nil)
			if err != nil {
				return uniform.Answer{}, err
			}

			return PageClock(page)
		})
		if err != nil {
			return err
		}

		uniform.ReadRule(ctx, &reading, func(ctx context.Context) (uniform.Rule, error) {
			summer, err := session.Get(ctx, summerPage, nil)
			if err != nil {
				return uniform.Rule{}, err
			}

			return compareRule(zoneRule(), page, summer)
		})
		uniform.PrintClock(req, &reading)

		return nil
	})
}

// compareRule compares the zone of dateTimeInfo in the time page and the state, mode and predefined rule
// dstCfgInfo starts with in the summer time page, with want: zoneRule, or its zone alone.
func compareRule(want web.Form, page, summer string) (uniform.Rule, error) {
	values, layout, err := timeArray(page)
	rule := arrayValues(summerInfo, summer)

	if err != nil || len(values) <= layout[fieldZone] || len(rule) < len(want)-1 {
		return uniform.Rule{}, fmt.Errorf("%w: no time zone or summer time in the pages", switches.ErrUnexpected)
	}

	have := map[string]string{"slct_time_zone": values[layout[fieldZone]]}
	for index, field := range want[1:] {
		have[field.Name] = rule[index]
	}

	return uniform.CompareRule(want, have), nil
}

// arrayValues are the values of the array pattern captures in page, without spaces or quotes. A pattern
// with a group for each way of writing the array captures it in the one that matched.
func arrayValues(pattern *regexp.Regexp, page string) []string {
	match := pattern.FindStringSubmatch(page)
	if match == nil {
		return []string{}
	}

	return splitArray(strings.Join(match[1:], ""))
}

// splitArray splits the text of an array into its values, without spaces or quotes.
func splitArray(text string) []string {
	values := strings.Split(text, ",")
	for index, value := range values {
		values[index] = strings.Trim(strings.TrimSpace(value), `"'`)
	}

	return values
}

// PageClock reads the date and time of dateTimeInfo in the time page.
func PageClock(page string) (uniform.Answer, error) {
	values, layout, err := timeArray(page)
	if err != nil {
		return uniform.Answer{}, err
	}

	number := func(field int) int { return clockField(values[layout[field]]) }
	shown := strings.Join(values[:fieldZone], ",")

	value, ok := uniform.Date(number(fieldYear), number(fieldMonth), number(fieldDay), number(fieldHour),
		number(fieldMinute), number(fieldSecond), uniform.Unzoned())
	if !ok {
		return uniform.Answer{}, fmt.Errorf("%w: dateTimeInfo %s is not a date", switches.ErrUnexpected, shown)
	}

	return uniform.Answer{Time: value, Shown: "dateTimeInfo " + shown, Note: "", Zoned: false}, nil
}

// clockField reads one number of dateTimeInfo; -1 when it is not a number.
func clockField(text string) int {
	number, err := strconv.Atoi(text)
	if err != nil {
		return -1
	}

	return number
}

// shownTime is the time source (sIndex: 0 manual, 1 NTP, 2 PC) and dateTimeInfo, with the values in the order
// layoutOf tells.
func shownTime(page string) string {
	matches := timeShown.FindAllString(page, -1)
	parts := make([]string, 0, len(matches))

	for _, match := range matches {
		match = strings.ReplaceAll(match, " ", "")
		if !timeSource.MatchString(match) {
			match = match[strings.IndexAny(match, "([")+1:]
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

	var (
		before    string
		uploadErr error
	)

	err = switches.Ending(ctx, req, Family(), func(session *Session) error {
		before, err = session.info(ctx)
		if err != nil {
			return err
		}

		if !strings.HasPrefix(before, hardware+"|") {
			return fmt.Errorf("%w: the hardware is %q, not %q; not upgrading", switches.ErrUnexpected,
				strings.Split(before, "|")[0], hardware)
		}

		req.Printf("%s: before: %s", req.Name, before)

		// Its error does not log out: the switch may be writing the image, and the session ends with the reboot.
		uploadErr = session.upload(ctx, req, req.Args.String(switches.ParamImage))

		return nil
	})
	if err == nil {
		err = uploadErr
	}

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

	response, err := s.web.PostMultipart(ctx, withToken("/userRpm/FirmwareAdRpm.htm", s.tid), []web.Part{
		{Name: "filename", Value: "", Path: image, File: "", Data: nil},
		{Name: tidField, Value: s.tid, Path: "", File: "", Data: nil},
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

	next, err := s.web.Get(ctx, withToken("/userRpm/"+match[1], s.tid), web.Timeout(uploadTimeout))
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

	var unread error

	for {
		if time.Since(start) > uploadTimeout {
			if unread != nil {
				return fmt.Errorf("%w: no new version in %s, and the last login failed: %w", switches.ErrUnexpected,
					uploadTimeout, unread)
			}

			return fmt.Errorf("%w: the version did not change in %s", switches.ErrUnexpected, uploadTimeout)
		}

		err := sleep.For(ctx, versionPoll)
		if err != nil {
			return err
		}

		var now, syslog string

		// Errors are expected while the switch writes and reboots: the loop retries.
		unread = with(ctx, req, func(session *Session) error {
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
