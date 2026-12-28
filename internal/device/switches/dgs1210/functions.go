package dgs1210

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/device/reach"
	"github.com/inode64/netbrida/internal/device/switches"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/sleep"
	"github.com/inode64/netbrida/internal/transport/web"
)

const (
	defaultSyslogLevel = 6
	settlePause        = 5 * time.Second
	// showSwitch shows the clock on the console as its System Time line: the 6.x console has no show time.
	showSwitch    = "show switch"
	clockPause    = 3 * time.Second
	webPort       = "80"
	loginAttempts = 20
	loginRetry    = 10 * time.Second
	glimpse       = 120
)

// ErrColdBoot reports a firmware written over the image in use, which only a power cycle boots properly.
var ErrColdBoot = errors.New("firmware written over the image in use")

// Specs returns the DGS-1210 functions.
func Specs() []*action.Spec {
	family := switches.DGS1210

	return []*action.Spec{
		switches.BackupSpec(family, backup),
		switches.RestoreSpec(family, restore),
		switches.ConfigureSpec(family, configure),
		switches.TimeSpec(family, setTime),
		switches.ClockSpec(family, func(ctx context.Context, req *action.Request) error {
			return switches.ConsoleClockAndRule(ctx, req, showSwitch, func(ctx context.Context) (string, error) {
				return switches.Transcript(ctx, req, []string{showSwitch, "logout"}, "", clockPause)
			}, func(ctx context.Context) (uniform.Rule, error) { return zoneRule(ctx, req) })
		}),
		switches.SecuritySpec(family, security),
		switches.InterfacesSpec(family, interfaces),
		switches.UptimeSpec(family, uptime),
		switches.SNMPSpec(family, snmp),
		switches.PortsSpec(family, ports),
		switches.PortStateSpec(family, portState),
		switches.RebootSpec(family, reboot),
		switches.FirmwareSpec(family, firmware),
	}
}

// backup downloads both configurations as the Backup button does: FWstatus.js, then config.bin with CFGID.
// Only the one the switch boots with must succeed, so it must be known: a DGS-1210-28P answers for the other a
// bare HTML page without HTTP headers.
func backup(ctx context.Context, req *action.Request) error {
	return with(ctx, req, func(session *Session) error {
		boot, err := session.bootConfig(ctx)
		if err != nil {
			return err
		}

		for _, configID := range []string{"1", "2"} {
			err = session.backup(ctx, req, configID)
			if err != nil && configID == boot {
				return err
			}

			if err != nil {
				req.Printf("%s: config_id %s, which the switch does not boot with, not saved: %v", req.Name,
					configID, err)
			}
		}

		return nil
	})
}

func (s *Session) backup(ctx context.Context, req *action.Request, configID string) error {
	stamp := strconv.FormatInt(time.Now().UnixMilli(), 10)

	status, err := s.web.Get(ctx, "/iss/specific/FWstatus.js?Gambit="+s.gambit+"&dumy="+stamp)
	if err != nil {
		return err
	}

	req.Printf("%s: FWstatus %s", req.Name, switches.Brief(status.Text(), glimpse))

	config, err := s.web.Get(ctx, "/config.bin?Gambit="+s.gambit+"&dumy="+stamp+"&CFGID="+configID,
		web.Referer(s.web.URL("/iss/Backup.htm?Gambit="+s.gambit)))
	if err != nil {
		return err
	}

	if !config.Success() || switches.WebPage(config.Body) {
		return fmt.Errorf("%w: config_id %s answers HTTP %d %s", switches.ErrUnexpected, configID,
			config.Status, switches.Brief(config.Text(), glimpse))
	}

	path, err := uniform.SaveBackup(req, "-config_"+configID+".bin", config.Body)
	if err != nil {
		return err
	}

	req.Printf("%s: config_id %s -> %s (%d bytes)", req.Name, configID, path, len(config.Body))

	return nil
}

var (
	sysInfo      = regexp.MustCompile(`SysInfo_Setting *= *\[[^]]*\]`)
	syslogInfo   = regexp.MustCompile(`System_Log_Setting *= *\[[^]]*\]`)
	sysInfoValue = regexp.MustCompile(`'([^']*)'|(\d+)`)
)

// configure sets the name, keeping location and session timeout, and sends syslog with timestamps to this
// host from facility local0. The state goes first: with syslog off the web disables the server fields.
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
	err := s.showSystem(ctx, req, "before")
	if err == nil {
		err = s.setName(ctx, req, req.Args.String(switches.ParamName))
	}

	if err == nil && server != "" {
		err = s.setSyslog(ctx, req, server, level)
	}

	if err == nil {
		err = s.showSystem(ctx, req, "after")
	}

	if err != nil {
		return err
	}

	return switches.SaveConfiguration(ctx, req, s)
}

func (s *Session) showSystem(ctx context.Context, req *action.Request, when string) error {
	system, err := s.data(ctx, "Sys.js")
	if err != nil {
		return err
	}

	syslog, err := s.data(ctx, "SystemLogSetting.js")
	if err != nil {
		return err
	}

	req.Printf("%s: %s %s / %s", req.Name, when, sysInfo.FindString(system), syslogInfo.FindString(syslog))

	return nil
}

func (s *Session) setName(ctx context.Context, req *action.Request, name string) error {
	if name == "" {
		return nil
	}

	system, err := s.data(ctx, "Sys.js")
	if err != nil {
		return err
	}

	values := sysInfoValues(system)
	if len(values) < 5 { //nolint:mnd // Location and timeout are the fourth and fifth values.
		return fmt.Errorf("%w: SysInfo_Setting has %d values", switches.ErrUnexpected, len(values))
	}

	response, err := s.post(ctx, "System_Setting.htm", "Sys.js", web.Values(
		"FormName", "sys_set", "sys", name, "loc", values[3], "SysTimeout", values[4], "srv", "80", "over", "",
	))
	if err != nil {
		return err
	}

	req.Printf("%s: name -> HTTP %d", req.Name, response.Status)

	system, err = s.data(ctx, "Sys.js")
	if err != nil {
		return err
	}

	const position = 2
	if values = sysInfoValues(system); len(values) <= position || values[position] != name {
		return fmt.Errorf("%w: the switch did not take the name %s, not saved", switches.ErrUnexpected, name)
	}

	return nil
}

// sysInfoValues are the values of SysInfo_Setting in Sys.js.
func sysInfoValues(system string) []string {
	matches := sysInfoValue.FindAllStringSubmatch(sysInfo.FindString(system), -1)
	values := make([]string, len(matches))

	for index, match := range matches {
		values[index] = match[1] + match[2]
	}

	return values
}

func (s *Session) setSyslog(ctx context.Context, req *action.Request, server string, level int) error {
	response, err := s.post(ctx, "System_Log_Settings.htm", "SystemLogSetting.js",
		web.Values("FormName", "formSystemlogstate", "SyslogState", "1"))
	if err != nil {
		return err
	}

	req.Printf("%s: syslog state -> HTTP %d", req.Name, response.Status)

	response, err = s.post(ctx, "System_Log_Settings.htm", "SystemLogSetting.js", web.Values(
		"FormName", "formsystemlog", "SrvIpType", "1", "IsLinkLocal", "0", "InterfaceName", "",
		"DestinationIP", "", "radio_serverip", "on", "DesIP", server, "Tlog", strconv.Itoa(level),
		"DesIP_v6", "", "FA", "128", "DesIP_Domain", "", "UP", "514", "Time_Stamp", "1",
	))
	if err != nil {
		return err
	}

	req.Printf("%s: syslog to %s -> HTTP %d", req.Name, server, response.Status)

	return nil
}

var timeVariables = regexp.MustCompile(
	`(?m)^ *var (SNTP_Time_Status|SNTP_Server|TimeZone_Setting|TimeZoneRpt_Table_Setting) *=.*$`,
)

// setTime uses the web because the console of these switches has no SNTP. Summer time is periodic: week 0
// is the last one, day 0 Sunday, months 1 to 12.
func setTime(ctx context.Context, req *action.Request) error {
	server, err := req.Server(ctx)
	if err != nil {
		return err
	}

	return with(ctx, req, func(session *Session) error {
		err := session.showTime(ctx, req, "before")
		if err != nil {
			return err
		}

		// The hidden fields as apply() leaves them with three IPv4 servers.
		response, err := session.post(ctx, "Sntp_TimeSettings.htm", "SNTPTimeSet.js", web.Values(
			"SNTP_STATUS", "1", "PriSrvIpType", "1", "SecSrvIpType", "1", "ThiSrvIpType", "1",
			"Pri_IsLinkLocal", "0", "Sec_IsLinkLocal", "0", "Thi_IsLinkLocal", "0",
			"PriInterfaceName", "", "SecInterfaceName", "", "ThiInterfaceName", "",
			"h_day", "", "h_mon", "", "h_year", "", "hr", "", "min", "", "sec", "",
			"pri_radio_serverip", "1", "PRI_SERVER_v4", server, "PRI_SERVER_v6", "", "PRI_SERVER_domain", "",
			"sec_radio_serverip", "1", "SEC_SERVER_v4", "0.0.0.0", "SEC_SERVER_v6", "", "SEC_SERVER_domain", "",
			"thi_radio_serverip", "1", "THI_SERVER_v4", "0.0.0.0", "THI_SERVER_v6", "", "THI_SERVER_domain", "",
			"POLL_TIME", "720",
		))
		if err != nil {
			return err
		}

		req.Printf("%s: SNTP from %s -> HTTP %d", req.Name, server, response.Status)

		response, err = session.post(ctx, "Sntp_TimeZoneSettings.htm", "SNTPTimeZone.js", zoneForm())
		if err != nil {
			return err
		}

		req.Printf("%s: time zone -> HTTP %d", req.Name, response.Status)

		err = session.setName(ctx, req, req.Args.String(switches.ParamName))
		if err == nil {
			err = sleep.For(ctx, settlePause)
		}

		if err == nil {
			err = session.showTime(ctx, req, "after")
		}

		if err == nil {
			err = session.checkZone(ctx)
		}

		if err != nil {
			return err
		}

		return switches.SaveConfiguration(ctx, req, session)
	})
}

// checkZone fails when the switch kept another time zone or summer time than those setTime posts.
func (s *Session) checkZone(ctx context.Context) error {
	text, err := s.data(ctx, "SNTPTimeZone.js")
	if err != nil {
		return err
	}

	if rule := compareZone(text); len(rule.Differs) > 0 {
		return fmt.Errorf("%w: the switch did not take the time zone, not saved: %s", switches.ErrUnexpected,
			strings.Join(rule.Differs, "; "))
	}

	return nil
}

// zoneForm is the time zone form setTime posts: recurring summer time of 60 minutes, UTC+01:00, from the last
// Sunday of March at 02:00 to the last Sunday of October at 03:00.
func zoneForm() web.Form {
	return web.Values(
		"DST_STATUS", "2", "DST_OFFSET", "60", "GMT_SIGN", "1", "GMT_HR", "1", "GMT_MIN", "0",
		"RPT_START_MON", "3", "RPT_START_WEEK", "0", "RPT_START_WEEKDAY", "0", "RPT_START_HR", "2",
		"RPT_START_MIN", "0", "RPT_END_MON", "10", "RPT_END_WEEK", "0", "RPT_END_WEEKDAY", "0",
		"RPT_END_HR", "3", "RPT_END_MIN", "0",
	)
}

// zoneArrays name the values of the arrays of SNTPTimeZone.js by the fields of the time zone form, in the order
// the form page reads them.
func zoneArrays() map[string][]string {
	return map[string][]string{
		"TimeZone_Setting": {"DST_STATUS", "DST_OFFSET", "GMT_SIGN", "GMT_HR", "GMT_MIN"},
		"TimeZoneRpt_Table_Setting": {
			"RPT_START_MON", "RPT_START_WEEK", "RPT_START_WEEKDAY", "RPT_START_HR", "RPT_START_MIN",
			"RPT_END_MON", "RPT_END_WEEK", "RPT_END_WEEKDAY", "RPT_END_HR", "RPT_END_MIN",
		},
	}
}

var zoneArray = regexp.MustCompile(`(?m)^ *var (TimeZone_Setting|TimeZoneRpt_Table_Setting) *= *\[([^\]]*)\]`)

// zoneRule compares the time zone settings of the web with those setTime posts.
func zoneRule(ctx context.Context, req *action.Request) (uniform.Rule, error) {
	var text string

	err := with(ctx, req, func(session *Session) error {
		var err error

		text, err = session.data(ctx, "SNTPTimeZone.js")

		return err
	})
	if err != nil {
		return uniform.Rule{}, err
	}

	return compareZone(text), nil
}

// compareZone compares the arrays of SNTPTimeZone.js with the form setTime posts.
func compareZone(text string) uniform.Rule {
	have := map[string]string{}

	for _, match := range zoneArray.FindAllStringSubmatch(text, -1) {
		values := strings.Split(match[2], ",")
		for index, name := range zoneArrays()[match[1]] {
			if index < len(values) {
				have[name] = strings.TrimSpace(values[index])
			}
		}
	}

	return uniform.CompareRule(zoneForm(), have)
}

func (s *Session) showTime(ctx context.Context, req *action.Request, when string) error {
	req.Printf("%s: %s:", req.Name, when)

	for _, script := range []string{"SNTPTimeSet.js", "SNTPTimeZone.js"} {
		text, err := s.data(ctx, script)
		if err != nil {
			return err
		}

		for _, line := range timeVariables.FindAllString(text, -1) {
			req.Printf("    %s", strings.TrimSpace(line))
		}
	}

	return nil
}

// descriptionLimit is the maxlength of the description field of Port_Description.htm.
const descriptionLimit = 32

// ports posts one description per port, as the form does, and saves. The form takes the port number without
// the leading zero the page shows and, like its checkInput(), only printable ASCII.
func ports(ctx context.Context, req *action.Request) error {
	list, err := portTexts(req.Args.Lines(switches.ParamDescriptions))
	if err != nil {
		return err
	}

	return with(ctx, req, func(session *Session) error {
		for _, item := range list {
			response, err := session.post(ctx, "Port_Description.htm", "PortDescSetting.js", web.Values(
				"port_f", strconv.Itoa(item.port), "port_t", strconv.Itoa(item.port), "port_description", item.text,
			))
			if err != nil {
				return err
			}

			req.Printf("%s: port %d -> HTTP %d", req.Name, item.port, response.Status)
		}

		text, err := session.data(ctx, "PortDescSetting.js")
		if err != nil {
			return err
		}

		err = switches.SaveConfiguration(ctx, req, session)
		if err != nil {
			return err
		}

		return applied(req, list, portDescriptions(text))
	})
}

// applied shows the description the switch now has for each port of list, and fails when one is not the wanted:
// the form answers the same whether it took it or not.
func applied(req *action.Request, list []portText, now map[int]string) error {
	var failed []string

	for _, item := range list {
		text, listed := now[item.port]
		req.Printf("%s: port %d: %q", req.Name, item.port, text)

		if !listed || text != item.text {
			failed = append(failed, strconv.Itoa(item.port))
		}
	}

	if len(failed) != 0 {
		return fmt.Errorf("%w: the switch does not show the description given to port %s", switches.ErrUnexpected,
			strings.Join(failed, ", "))
	}

	return nil
}

// portText is the description to give one port.
type portText struct {
	text string
	port int
}

// portTexts reads PORT|text lines; the web takes the port as a number, which interfaces prints without the
// leading zero of its own lists.
func portTexts(lines []string) ([]portText, error) {
	list := make([]portText, 0, len(lines))

	for _, line := range lines {
		port, text, err := switches.Port(line)
		if err != nil {
			return nil, err
		}

		number, err := strconv.Atoi(port)
		if err != nil || number < 1 {
			return nil, fmt.Errorf("%w: port %q is not a port number", action.ErrArguments, port)
		}

		if len(text) > descriptionLimit || strings.IndexFunc(text, unprintable) >= 0 {
			return nil, fmt.Errorf("%w: the description of port %d takes up to %d printable ASCII characters",
				action.ErrArguments, number, descriptionLimit)
		}

		list = append(list, portText{port: number, text: text})
	}

	return list, nil
}

func unprintable(char rune) bool { return char < ' ' || char > '~' }

// reboot posts the reboot form without saving, waits for the switch to leave and come back and shows its
// images.
func reboot(ctx context.Context, req *action.Request) error {
	err := switches.Ending(ctx, req, Family(), func(session *Session) error { return session.reboot(ctx, req) })
	if err != nil {
		return err
	}

	return waitBack(ctx, req, switches.RebootDown)
}

func (s *Session) reboot(ctx context.Context, req *action.Request) error {
	const page = "Reboot.htm"

	// Without its form the switch gets no order, so there is no reboot to wait for.
	gambit, err := s.formGambit(ctx, page)
	if err != nil {
		return err
	}

	response, err := s.submit(ctx, gambit, page, "Reboot_js.js", web.Values(
		"FormName", "reboot", "radsave_flag", "0", "saveornot", "0", "over", "",
	),
		web.Timeout(30*time.Second)) //nolint:mnd // The switch may drop the connection while rebooting.
	if err != nil {
		// The switch may close the connection as it goes down; waiting tells.
		req.Printf("%s: reboot (%s): %v", req.Name, time.Now().Format(time.TimeOnly), err)

		return nil
	}

	req.Printf("%s: reboot (%s): HTTP %d %s", req.Name, time.Now().Format(time.TimeOnly), response.Status,
		switches.Brief(response.Text(), 400)) //nolint:mnd // The useful part of the answer.

	return nil
}

func waitBack(ctx context.Context, req *action.Request, down time.Duration) error {
	err := reach.Bounce(ctx, req, webPort, down, switches.RebootUp)
	if errors.Is(err, reach.ErrNotBack) {
		return fmt.Errorf("%w; if what hangs from it still answers, it is stuck switching: power cycle it", err)
	}

	if err != nil {
		return err
	}

	return showImagesAfter(ctx, req)
}

func showImagesAfter(ctx context.Context, req *action.Request) error {
	var err error

	for attempt := range loginAttempts {
		if attempt > 0 {
			err = sleep.For(ctx, loginRetry)
			if err != nil {
				return err
			}
		}

		err = with(ctx, req, func(session *Session) error {
			images, imagesErr := session.Images(ctx)
			if imagesErr != nil {
				return imagesErr
			}

			req.Printf("%s: now:", req.Name)
			printImages(req, images)

			return nil
		})
		if err == nil || errors.Is(err, switches.ErrLogin) {
			return err
		}
	}

	return err
}

func printImages(req *action.Request, images *Images) {
	for _, line := range images.Lines {
		req.Printf("    %s", line)
	}
}

// Fields of FWstatus_json.js; some firmware quote appendGambit with ' and others with ".
var statusValue = regexp.MustCompile(`var (\w+) *= *['"]?([^;'"]*)['"]?;`)

// status reads a firmware and configuration transfer state script (FWstatus.js or FWstatus_json.js) with the
// Gambit of the page that asks for it.
func (s *Session) status(ctx context.Context, script, gambit string) (map[string]string, error) {
	stamp := strconv.FormatInt(time.Now().UnixMilli(), 10)

	response, err := s.web.Get(ctx, "/iss/specific/"+script+gambitQuery+gambit+"&dumy="+stamp)
	if err != nil {
		return nil, err
	}

	values := map[string]string{}
	for _, match := range statusValue.FindAllStringSubmatch(response.Text(), -1) {
		values[match[1]] = strings.TrimSpace(match[2])
	}

	return values, nil
}

const (
	firmwareStatus = "FWstatus_json.js"
	uploadTimeout  = 900 * time.Second
	statusEvery    = 3 * time.Second
	fwDone         = "3"
	fwFailed       = "2"
	fwBusy         = "1"
)

// firmware writes the image not in use, as the web chooses it, follows FWstatus_json.js until the switch
// reports success, checks the version, makes it the boot image and reboots without saving. If the switch
// wrote the image in use instead, it does not reboot: a soft reboot left a DGS-1210-10P without
// management (but switching) until power cycled, and a cold boot then started the new version.
func firmware(ctx context.Context, req *action.Request) error {
	version, err := switches.Required(req, switches.ParamVersion)
	if err != nil {
		return err
	}

	image := req.Args.String(switches.ParamImage)

	err = switches.Ending(ctx, req, Family(), func(session *Session) error {
		return session.firmware(ctx, req, image, version)
	})
	if err != nil {
		return err
	}

	// The first reboot order after changing the boot image did nothing on a DGS-1210-28P.
	err = waitBack(ctx, req, 2*time.Minute) //nolint:mnd // See above.
	if errors.Is(err, reach.ErrNotDown) {
		return fmt.Errorf("%w; the boot image is already the new one: run reboot again", err)
	}

	return err
}

func (s *Session) firmware(ctx context.Context, req *action.Request, image, version string) error {
	before, err := s.Images(ctx)
	if err != nil {
		return err
	}

	req.Printf("%s: before:", req.Name)
	printImages(req, before)

	if before.BootImage == "" || !strings.Contains(before.Flags[0]+before.Flags[1], "c") {
		return fmt.Errorf("%w: the image table does not tell which image is in use; not writing any",
			switches.ErrUnexpected)
	}

	target := "1"
	if strings.Contains(before.Flags[0], "c") {
		target = "2"
	}

	if target == before.BootImage {
		return fmt.Errorf("%w: the free image (%s) is the boot image", switches.ErrUnexpected, target)
	}

	index, _ := strconv.Atoi(target) //nolint:errcheck // target is 1 or 2.
	if before.Versions[index-1] == version {
		req.Printf("%s: image %s already has %s; not uploading it again", req.Name, target, version)
	} else {
		err = s.upload(ctx, req, image, target)
		if err != nil {
			return err
		}
	}

	after, err := s.Images(ctx)
	if err != nil {
		return err
	}

	req.Printf("%s: after writing:", req.Name)
	printImages(req, after)

	return s.boot(ctx, req, after, before.BootImage, target, version)
}

func (s *Session) upload(ctx context.Context, req *action.Request, image, target string) error {
	gambit, err := s.formGambit(ctx, "Firmware_Upgrade.htm")
	if err != nil {
		return err
	}

	state, err := s.status(ctx, firmwareStatus, gambit)
	if err != nil {
		return err
	}

	if state["fw_status"] == fwBusy || state["cfg_status"] == fwBusy {
		return fmt.Errorf("%w: another operation is running: %v", switches.ErrUnexpected, state)
	}

	req.Printf("%s: uploading %s to image %s (%s)", req.Name, image, target, time.Now().Format(time.TimeOnly))

	// The fields, in the order the browser sends the upgrade form (aa is the HTTP radio button and
	// HttpImageID the copy selector, 1 by default): without them a DGS-1210-10P wrote the image in use.
	response, err := s.web.PostMultipart(ctx, "/iss/Firmware_Upgrade.htm", []web.Part{
		{Name: gambitName, Value: gambit, Path: "", File: "", Data: nil},
		{Name: "tftp_type", Value: "", Path: "", File: "", Data: nil},
		{Name: "server_iptype", Value: "", Path: "", File: "", Data: nil},
		{Name: "HttpUpgradeID", Value: target, Path: "", File: "", Data: nil},
		{Name: "aa", Value: "0", Path: "", File: "", Data: nil},
		{Name: "HttpImageID", Value: "1", Path: "", File: "", Data: nil},
		{Name: "web_upload", Value: "", Path: image, File: "", Data: nil},
	}, web.Referer(s.web.URL("/iss/Firmware_Upgrade.htm?Gambit="+gambit)), web.Timeout(uploadTimeout))
	if err != nil {
		return err
	}

	req.Printf("%s: upload done (%s), HTTP %d", req.Name, time.Now().Format(time.TimeOnly), response.Status)

	err = s.follow(ctx, req, gambit)
	if err != nil {
		return err
	}

	_, err = s.web.Get(ctx, "/iss/specific/fwupgrade.js?Gambit="+gambit)

	return err
}

func (s *Session) follow(ctx context.Context, req *action.Request, gambit string) error {
	start, last := time.Now(), ""

	for {
		state, err := s.status(ctx, firmwareStatus, gambit)
		if err != nil {
			return err
		}

		if next := state["appendGambit"]; next != "" {
			gambit = next
		}

		if now := state["fw_status"] + "/" + state["rate_of_fw_progress"]; now != last {
			last = now

			req.Printf("%s: %s fw_status=%s progress=%s", req.Name, time.Now().Format(time.TimeOnly),
				state["fw_status"], state["rate_of_fw_progress"])
		}

		switch state["fw_status"] {
		case fwDone:
			return nil
		case fwFailed:
			return fmt.Errorf("%w: the switch reports the upgrade failed", switches.ErrUnexpected)
		}

		if time.Since(start) > uploadTimeout {
			return fmt.Errorf("%w: no upgrade result in %s", switches.ErrUnexpected, uploadTimeout)
		}

		err = sleep.For(ctx, statusEvery)
		if err != nil {
			return err
		}
	}
}

// boot checks where the version went, makes the new image the boot one and reboots.
func (s *Session) boot(
	ctx context.Context, req *action.Request, after *Images, running, target, version string,
) error {
	index, _ := strconv.Atoi(target)  //nolint:errcheck // target is 1 or 2.
	inUse, _ := strconv.Atoi(running) //nolint:errcheck // Checked below.

	if after.Versions[index-1] != version {
		if inUse >= 1 && inUse <= 2 && after.Versions[inUse-1] == version {
			return fmt.Errorf("%w: %s went to image %s, which boots, not to the free %s; not rebooting "+
				"by software: power cycle the switch to boot it", ErrColdBoot, version, running, target)
		}

		return fmt.Errorf("%w: image %s has %q, not %s; boot image unchanged", switches.ErrUnexpected,
			target, after.Versions[index-1], version)
	}

	response, err := s.post(ctx, "Firmware_Information.htm", "Multi_Image.js", web.Values("BootUPImageID", target))
	if err != nil {
		return err
	}

	req.Printf("%s: boot image -> %s: HTTP %d", req.Name, target, response.Status)

	images, err := s.Images(ctx)
	if err != nil {
		return err
	}

	if images.BootImage != target {
		return fmt.Errorf("%w: the boot image is still %s; not rebooting", switches.ErrUnexpected,
			images.BootImage)
	}

	return s.reboot(ctx, req)
}

// security hardens the switch: only our read-only community (factory ones include private, read-write), DDP
// off (it lets D-Link Network Assistant find and configure the switch from any port), a 10 Mbit/s broadcast
// limit (global on this model, multicast untouched) and Trusted Host with global.management. The switch
// cuts off anyone not listed, so the first address must be this host's and each one is checked before the
// next.
func security(ctx context.Context, req *action.Request) error {
	community, err := req.SNMPCommunity()
	if err != nil {
		return err
	}

	managers := req.Config.Global.Management
	if len(managers) == 0 {
		return fmt.Errorf("%w: global.management is empty", action.ErrArguments)
	}

	server, err := req.Server(ctx)
	if err != nil {
		return err
	}

	if managers[0] != server {
		return fmt.Errorf("%w: the first address of global.management must be %s, this host's",
			action.ErrArguments, server)
	}

	return with(ctx, req, func(session *Session) error {
		err := session.communities(ctx, req, community)
		if err == nil {
			err = session.discovery(ctx, req)
		}

		if err == nil {
			err = session.storms(ctx, req)
		}

		if err == nil {
			err = session.trustedHosts(ctx, req, managers)
		}

		if err != nil {
			return err
		}

		return switches.SaveConfiguration(ctx, req, session)
	})
}

var communityRow = regexp.MustCompile(`\[\s*'([^']*)'\s*,\s*'([^']*)'\s*\]`)

type community struct{ name, view string }

// readCommunities reads the communities of the switch and hides them in the output, since other devices may take
// them too.
func (s *Session) readCommunities(ctx context.Context, req *action.Request) ([]community, error) {
	text, err := s.data(ctx, "SNMP_Community.js")
	if err != nil {
		return nil, err
	}

	var list []community

	for _, match := range communityRow.FindAllStringSubmatch(text, -1) {
		req.Masker.Add(match[1], "<COMMUNITY>")
		list = append(list, community{name: match[1], view: match[2]})
	}

	return list, nil
}

func (s *Session) communities(ctx context.Context, req *action.Request, ours string) error {
	list, err := s.readCommunities(ctx, req)
	if err != nil {
		return err
	}

	req.Printf("%s: SNMP before: %v", req.Name, list)

	wanted := community{name: ours, view: "ReadOnly"}
	if !slices.Contains(list, wanted) {
		response, postErr := s.post(ctx, "Snmp_Community.htm", "SNMP_Community.js", web.Values(
			"COMMUNITY_INDEX", ours, "SECURITY_NAME", "ReadOnly", "applybutton", "Add",
		))
		if postErr != nil {
			return postErr
		}

		req.Printf("%s: SNMP add -> HTTP %d", req.Name, response.Status)

		list, err = s.readCommunities(ctx, req)
		if err != nil {
			return err
		}
	}

	if !slices.Contains(list, wanted) {
		return fmt.Errorf("%w: the new community is not there; the others stay", switches.ErrUnexpected)
	}

	for _, item := range list {
		if item.name == ours {
			continue
		}

		response, postErr := s.post(ctx, "Snmp_Community_table.htm", "SNMP_Community.js", web.Values(
			"COMMUNITY_INDEX", item.name, "SECURITY_NAME", item.view, "ACTION", "Delete",
		))
		if postErr != nil {
			return postErr
		}

		req.Printf("%s: SNMP delete %s (%s) -> HTTP %d", req.Name, item.name, item.view, response.Status)
	}

	list, err = s.readCommunities(ctx, req)
	if err != nil {
		return err
	}

	req.Printf("%s: SNMP after: %v", req.Name, list)

	if !slices.Equal(list, []community{wanted}) {
		return fmt.Errorf("%w: the switch still has communities other than the read-only one", switches.ErrUnexpected)
	}

	return nil
}

var (
	ddpStatus   = regexp.MustCompile(`DDP_Status_Enable *= *[^;]*`)
	stormStatus = regexp.MustCompile(`(Broadcast_Storm_Control|selectsetting) *= *\[[^]]*\]`)
	// ddpOn and stormOff are how DGS-1210 of firmware 6 show DDP on and no storm control. What they show after the
	// change is not known, so only these tell that they ignored it.
	ddpOn    = regexp.MustCompile(`DDP_Status_Enable *= *'?1`)
	stormOff = regexp.MustCompile(`Broadcast_Storm_Control *= *\[ *'0' *, *'0'`)
)

// discovery turns DDP off; its form carries the Gambit in the action URL.
func (s *Session) discovery(ctx context.Context, req *action.Request) error {
	response, err := s.post(ctx, "DDP_Settings.htm", "Ddp.js?Gambit=GAMBIT", web.Values("ddp_setting", "2"))
	if err != nil {
		return err
	}

	text, err := s.data(ctx, "Ddp.js")
	if err != nil {
		return err
	}

	req.Printf("%s: DDP off -> HTTP %d: %s", req.Name, response.Status, ddpStatus.FindString(text))

	if ddpOn.MatchString(text) {
		return fmt.Errorf("%w: DDP is still on", switches.ErrUnexpected)
	}

	return nil
}

// storms limits broadcast: BcastEnabled 3 is Broadcast Only and S1 the threshold in Kbps (multiple of 16).
func (s *Session) storms(ctx context.Context, req *action.Request) error {
	response, err := s.post(ctx, "Broadcast_Storm_Control.htm", "BroadcastStorm.js", web.Values(
		"type", "formBroadcast", "B1", "1", "BcastEnabled", "3", "S1", "10240",
	))
	if err != nil {
		return err
	}

	text, err := s.data(ctx, "BroadcastStorm.js")
	if err != nil {
		return err
	}

	req.Printf("%s: storm control -> HTTP %d: %v", req.Name, response.Status, stormStatus.FindAllString(text, -1))

	if stormOff.MatchString(text) {
		return fmt.Errorf("%w: storm control is still off", switches.ErrUnexpected)
	}

	return nil
}

var (
	trustEnabled = regexp.MustCompile(`TrustHost_Enable *= *'\d'`)
	trustList    = regexp.MustCompile(`(?s)TrustIP\s*=\s*\[(.*?)\];`)
)

// trusted reports the Trusted Host state and whether host is listed. Only TrustIP counts: the same script
// has LoginIP with the address logged in from, and searching the whole file once took a missing host as
// added, which left this host out of a switch.
func (s *Session) trusted(ctx context.Context, host string) (string, bool, error) {
	text, err := s.data(ctx, "TrustHost.js")
	if err != nil {
		return "", false, err
	}

	list := trustList.FindStringSubmatch(text)
	listed := len(list) > 1 && strings.Contains(list[1], "'"+host+"'")

	state := trustEnabled.FindString(text)
	if len(list) > 1 {
		state += " TrustIP=[" + strings.Join(strings.Fields(list[1]), " ") + "]"
	}

	return state, listed, nil
}

func (s *Session) trustedHosts(ctx context.Context, req *action.Request, managers []string) error {
	state, _, err := s.trusted(ctx, "")
	if err != nil {
		return err
	}

	req.Printf("%s: Trusted Host before: %s", req.Name, state)

	// Once on, it cuts off every address it lacks: a cancelled run must not end before this host is added.
	ctx = context.WithoutCancel(ctx)

	response, err := s.post(ctx, "Trust_Host.htm", "TrustHost.js", web.Values(
		"FormName", "TrustedHostEnable", "trusthosttype", "1", "over", "",
	))
	if err != nil {
		// The answer may be all that was lost, with Trusted Host already on.
		return errors.Join(err, s.trustThisHost(ctx, req, managers[0]))
	}

	req.Printf("%s: Trusted Host on -> HTTP %d", req.Name, response.Status)

	err = s.trustThisHost(ctx, req, managers[0])
	if err != nil {
		return err
	}

	for _, host := range managers[1:] {
		err = s.trustHost(ctx, req, host)
		if err != nil {
			return err
		}
	}

	state, _, err = s.trusted(ctx, "")
	if err != nil {
		return err
	}

	req.Printf("%s: Trusted Host after: %s", req.Name, state)

	if strings.Contains(trustEnabled.FindString(state), "'0'") {
		return fmt.Errorf("%w: Trusted Host is still off, not saved", switches.ErrUnexpected)
	}

	return nil
}

// trustThisHost is trustHost for the address the switch must not keep out: it tries again when a request failed, as
// when its answer was lost, but not when the switch refused the address.
func (s *Session) trustThisHost(ctx context.Context, req *action.Request, host string) error {
	err := s.trustHost(ctx, req, host)
	if err == nil || errors.Is(err, switches.ErrUnexpected) {
		return err
	}

	return s.trustHost(ctx, req, host)
}

// trustHost adds host to Trusted Host unless it is there and checks it was added: without the first one
// (this host), adding the next would lock us out.
func (s *Session) trustHost(ctx context.Context, req *action.Request, host string) error {
	_, listed, err := s.trusted(ctx, host)
	if err != nil || listed {
		return err
	}

	response, err := s.post(ctx, "Trust_Host.htm", "TrustHost.js", web.Values(
		"FormName", "formAddHost", "IpType", "1", "ip", host, "radio_serverip", "1", "ipv4", host,
		"ipv4_netmask", "32", "mask", "255.255.255.255", "over", "",
	))
	if err != nil {
		return err
	}

	req.Printf("%s: Trusted Host %s -> HTTP %d", req.Name, host, response.Status)

	_, listed, err = s.trusted(ctx, host)
	if err != nil {
		return err
	}

	if !listed {
		return fmt.Errorf("%w: %s is not in Trusted Host; stopping", switches.ErrUnexpected, host)
	}

	return nil
}
