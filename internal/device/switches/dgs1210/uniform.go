package dgs1210

import (
	"bytes"
	"context"
	"fmt"
	"html"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/device/switches"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/transport/web"
)

const (
	restoreTimeout = 180 * time.Second
	// speedDisabled is the configured speed of a port set to Disabled in Port_Setting.htm.
	speedDisabled = "6"
	// trapBoxes are the trap checkboxes C1 to C9 of the SNMP form; C3 is a hidden field and C7 to C9
	// exist only on PoE models.
	trapBoxes    = 9
	hiddenTrap   = 3
	firstPoETrap = 7
)

var (
	// Port_Setting rows start with the port, the link (0 to 4 a speed, 7 unknown, 8 down) and the configured
	// speed, as Port_Status_table.htm reads them.
	portSettings = regexp.MustCompile(`(?s)Port_Setting\s*=\s*\[(.*?)\];`)
	portRow      = regexp.MustCompile(`\[\s*'(\d+)'\s*,\s*'(\d+)'\s*,\s*'(\d+)'` +
		`(?:\s*,\s*'\d+'\s*,\s*'\d+'\s*,\s*'(\d+)')?`)
	descriptionList = regexp.MustCompile(`(?s)Port_Description\s*=\s*\[(.*)\];`)
	descriptionRow  = regexp.MustCompile(`\[\s*'(\d+)'\s*,\s*'([^']*)'\s*\]`)
	// Switch_Status of Device.js: model, firmware, ..., [uptime as value and unit pairs], hardware version.
	switchStatus = regexp.MustCompile(`Switch_Status\s*=\s*\[\s*'([^']*)'\s*,\s*'([^']*)'`)
	switchUptime = regexp.MustCompile(`Switch_Status\s*=.*?\[\s*('\d+'\s*,\s*'days'[^\]]*)\]`)
	// Serial_Number of Device.js, which the SNMP agent of these switches does not publish.
	serialNumber = regexp.MustCompile(`Serial_Number\s*=\s*\[\s*\d+\s*,\s*'([^']*)'`)
	snmpState    = regexp.MustCompile(`SNMP_GlobalState\s*=\s*'?(\d)`)
	trapSetting  = regexp.MustCompile(`SNMP_Trap_Setting\s*=\s*\[([^\]]*)\]`)
	poeEnable    = regexp.MustCompile(`PoE_Enable\s*=\s*'?(\d+)`)
	lbdTrap      = regexp.MustCompile(`LBD_Trap_Enable\s*=\s*\[([^\]]*)\]`)
)

// interfaces reads the data scripts of Port_Setting.htm and Port_Description.htm.
func interfaces(ctx context.Context, req *action.Request) error {
	return with(ctx, req, func(session *Session) error {
		settings, err := session.data(ctx, "PortSetting.js")
		if err != nil {
			return err
		}

		descriptions, err := session.data(ctx, "PortDescSetting.js")
		if err != nil {
			return err
		}

		list, err := portList(settings, descriptions)
		if err != nil {
			return err
		}

		return switches.PrintPorts(ctx, req, list)
	})
}

// portList names each port by its number, which is what the description form takes.
func portList(settings, descriptions string) ([]uniform.Port, error) {
	block := portSettings.FindStringSubmatch(settings)
	if block == nil {
		return nil, fmt.Errorf("%w: no Port_Setting in PortSetting.js", switches.ErrUnexpected)
	}

	texts := map[int]string{}

	if list := descriptionList.FindStringSubmatch(descriptions); list != nil {
		for _, row := range descriptionRow.FindAllStringSubmatch(list[1], -1) {
			number, err := strconv.Atoi(row[1])
			if err == nil {
				texts[number] = html.UnescapeString(strings.ReplaceAll(row[2], "&nbsp;", " "))
			}
		}
	}

	rows := portRow.FindAllStringSubmatch(block[1], -1)
	list := make([]uniform.Port, 0, len(rows))

	for _, row := range rows {
		number, err := strconv.Atoi(row[1])
		if err != nil {
			return nil, fmt.Errorf("%w: port %q in PortSetting.js", switches.ErrUnexpected, row[1])
		}

		port := uniform.Port{
			Connection:  map[string]string{"0": "copper", "1": "copper", "2": "fiber", "3": "fiber"}[row[4]],
			Name:        strconv.Itoa(number),
			Status:      uniform.StatusDown,
			Speed:       "",
			Description: texts[number],
		}

		if speed := linkSpeed(row[2]); row[3] == speedDisabled {
			port.Status = uniform.StatusDisabled
		} else if speed != "" {
			port.Status, port.Speed = uniform.StatusUp, speed
		}

		list = append(list, port)
	}

	return list, nil
}

// linkSpeed is getLinkStatusText of Port_Status_table.htm for a port with link; empty otherwise.
func linkSpeed(code string) string {
	switch code {
	case "0":
		return "1000M Full"
	case "1":
		return "100M Full"
	case "2":
		return "100M Half"
	case "3":
		return "10M Full"
	case "4":
		return "10M Half"
	default:
		return ""
	}
}

// uptime reads the data scripts of DeviceInfotable.htm.
func uptime(ctx context.Context, req *action.Request) error {
	return with(ctx, req, func(session *Session) error {
		device, err := session.data(ctx, "Device.js")
		if err != nil {
			return err
		}

		system, err := session.data(ctx, "Sys.js")
		if err != nil {
			return err
		}

		status := switchStatus.FindStringSubmatch(device)
		if status == nil {
			return fmt.Errorf("%w: no Switch_Status in Device.js", switches.ErrUnexpected)
		}

		info := uniform.System{
			Name: "", Model: status[1], Serial: serialOf(device), Firmware: status[2], Uptime: uptimeOf(device),
		}

		var values []string
		for _, match := range sysInfoValue.FindAllStringSubmatch(sysInfo.FindString(system), -1) {
			values = append(values, match[1]+match[2])
		}

		if len(values) > 2 { //nolint:mnd // The system name is the third value of SysInfo_Setting.
			info.Name = values[2]
		}

		uniform.PrintSystem(req, info)

		return nil
	})
}

// serialOf is the serial number of Device.js, or empty.
func serialOf(device string) string {
	if serial := serialNumber.FindStringSubmatch(device); serial != nil {
		return serial[1]
	}

	return ""
}

// uptimeOf is the running time of Switch_Status in Device.js, as its value and unit pairs say it, or empty.
func uptimeOf(device string) string {
	match := switchUptime.FindStringSubmatch(device)
	if match == nil {
		return ""
	}

	var parts []string

	pairs := quoted.FindAllStringSubmatch(match[1], -1)
	for index := 0; index+1 < len(pairs); index += 2 {
		parts = append(parts, pairs[index][1]+" "+pairs[index+1][1])
	}

	return strings.Join(parts, ", ")
}

// snmp uses SNMP Global Settings (Snmp_Global_State_Settings.htm), which turns the agent on and off and
// keeps the communities.
func snmp(ctx context.Context, req *action.Request) error {
	state, err := uniform.State(req)
	if err != nil {
		return err
	}

	return with(ctx, req, func(session *Session) error {
		enabled, err := session.snmpEnabled(ctx)
		if err != nil {
			return err
		}

		if want := state == uniform.StateEnable; state != uniform.StateShow && enabled != want {
			err = session.setSNMP(ctx, req, want)
			if err != nil {
				return err
			}

			enabled = want
		}

		req.Printf("%s: SNMP %s", req.Name, enabledText(enabled))

		return nil
	})
}

func enabledText(enabled bool) string {
	if enabled {
		return "enabled"
	}

	return "disabled"
}

func (s *Session) snmpEnabled(ctx context.Context) (bool, error) {
	text, err := s.data(ctx, "SNMP_GlobalState.js")
	if err != nil {
		return false, err
	}

	match := snmpState.FindStringSubmatch(text)
	if match == nil {
		return false, fmt.Errorf("%w: no SNMP_GlobalState in SNMP_GlobalState.js", switches.ErrUnexpected)
	}

	return match[1] == "1", nil
}

// setSNMP posts the form, checks the switch took it and saves.
func (s *Session) setSNMP(ctx context.Context, req *action.Request, enable bool) error {
	form, err := s.snmpForm(ctx, enable)
	if err != nil {
		return err
	}

	response, err := s.post(ctx, "Snmp_Global_State_Settings.htm", "SNMP_Trap.js", form)
	if err != nil {
		return err
	}

	req.Printf("%s: SNMP %s -> HTTP %d", req.Name, enabledText(enable), response.Status)

	enabled, err := s.snmpEnabled(ctx)
	if err != nil {
		return err
	}

	if enabled != enable {
		return fmt.Errorf("%w: SNMP is still %s", switches.ErrUnexpected, enabledText(enabled))
	}

	return s.save(ctx, req)
}

// snmpForm is formSNMPTrap as the browser sends it. SNMP_Trap.js, which the page loads, says which trap
// boxes are ticked; chkTrapEnable() disables them all, so they go only when enabling. C3 is a hidden field,
// sent empty, and C7 to C9 exist only when PoE_Enable is 1.
func (s *Session) snmpForm(ctx context.Context, enable bool) (web.Form, error) {
	if !enable {
		return web.Values("enabled_flag", "0", "trapApply", "Apply", "post_url", "cgi_snmp_trap."), nil
	}

	text, err := s.data(ctx, "SNMP_Trap.js")
	if err != nil {
		return nil, err
	}

	settings := quotedValues(trapSetting, text)
	poe := poeEnable.FindStringSubmatch(text)
	form := web.Values("enabled_flag", "1")

	for box := 1; box <= trapBoxes; box++ {
		name := "C" + strconv.Itoa(box)

		switch {
		case box == hiddenTrap:
			form.Add(name, "")
		case box >= firstPoETrap && (len(poe) < 2 || poe[1] != "1"):
			// The page does not have this box.
		case box <= len(settings) && settings[box-1] == "1":
			form.Add(name, "on")
		}
	}

	if lbd := quotedValues(lbdTrap, text); len(lbd) > 1 && lbd[0] == "1" && lbd[1] == "1" {
		form.Add("D3", "on")
	}

	form.Add("trapApply", "Apply")
	form.Add("post_url", "cgi_snmp_trap.")

	return form, nil
}

// quotedValues returns the quoted values of the array pattern matches in text.
func quotedValues(pattern *regexp.Regexp, text string) []string {
	match := pattern.FindStringSubmatch(text)
	if match == nil {
		return nil
	}

	var values []string
	for _, value := range quoted.FindAllStringSubmatch(match[1], -1) {
		values = append(values, value[1])
	}

	return values
}

// restore uploads the file as the Restore button of Backup.htm does, into the configuration the switch boots
// from. The switch then reboots by itself to apply it (its manual: "Switch will reboot after restore"), so
// there is no logout and the function waits for it to come back.
func restore(ctx context.Context, req *action.Request) error {
	data, err := uniform.ReadRestore(req)
	if err != nil {
		return err
	}

	if bytes.HasPrefix(bytes.TrimSpace(data), []byte("<")) {
		return fmt.Errorf("%w: %s is a web page, not a configuration", action.ErrArguments,
			req.Args.String(uniform.ParamFile))
	}

	conn, err := switches.Open(ctx, req, Family())
	if err != nil {
		return err
	}

	session, isDGS := conn.Session.(*Session)
	if !isDGS {
		return fmt.Errorf("%w: not a DGS-1210 session", switches.ErrUnexpected)
	}

	err = session.restore(ctx, req, data)
	if err != nil {
		_ = conn.Close(ctx) //nolint:errcheck // The restore error is the one to report.

		return err
	}

	return waitBack(ctx, req, switches.RebootDown)
}

// restore sends formRestore with the browser's fields, after FWstatus.js shows no transfer running, as
// warning() checks; HttpUpgradeID repeats the chosen HttpconfigID.
func (s *Session) restore(ctx context.Context, req *action.Request, data []byte) error {
	configID, err := s.bootConfig(ctx)
	if err != nil {
		return err
	}

	gambit, err := s.formGambit(ctx, "Backup.htm")
	if err != nil {
		return err
	}

	state, err := s.status(ctx, "FWstatus.js", gambit)
	if err != nil {
		return err
	}

	if state["fw_status"] == fwBusy || state["cfg_status"] == fwBusy {
		return fmt.Errorf("%w: another transfer is running: %v", switches.ErrUnexpected, state)
	}

	fields := web.Values(
		gambitName, gambit, "FormName", "restore", "HttpUpgradeID", configID, "aa", "1", "HttpconfigID", configID,
	)

	response, err := s.web.PostMultipart(ctx, "/iss/Backup.htm",
		append(fields.Parts(), web.FileData("web_upload", "config.bin", data)),
		web.Referer(s.web.URL("/iss/Backup.htm?Gambit="+gambit)), web.Timeout(restoreTimeout))
	if err != nil {
		// The switch may drop the connection as it starts rebooting; waiting tells.
		req.Printf("%s: restore into config_id %s (%s): %v", req.Name, configID, time.Now().Format(time.TimeOnly),
			err)

		return nil
	}

	if !response.Success() {
		return fmt.Errorf("%w: restore answers HTTP %d %s", switches.ErrUnexpected, response.Status,
			switches.Brief(response.Text(), glimpse))
	}

	req.Printf("%s: %d bytes into config_id %s, the boot configuration (%s): HTTP %d; the switch reboots to "+
		"apply it", req.Name, len(data), configID, time.Now().Format(time.TimeOnly), response.Status)

	return nil
}
