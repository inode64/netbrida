package tplinklegacy

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/device/reach"
	"github.com/inode64/netbrida/internal/device/switches"
	"github.com/inode64/netbrida/internal/device/switches/tplinknew"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/transport/web"
)

const (
	portPage      = "/userRpm/PortStatusSetRpm.htm"
	snmpPage      = "/userRpm/SNMPv3GlobalConfigRpm.htm"
	communityPage = "/userRpm/SNMPv3CommunityConfigRpm.htm"
	// communityLength is the longest community the web takes.
	communityLength = 16
	// webReadOnly is how the community page names read-only access.
	webReadOnly = "1"
	restorePage = "/userRpm/ConfFileDownloadRpm.htm"
	// unitBackupPage is the backup page of the T2600G, which lists its units.
	unitBackupPage = "/userRpm/ConfFileBckRpm.htm"
	restoreAction  = "/userRpm/ConfFileDownLoadAdRpm"
	// restoreNext is the page that applies an uploaded configuration, loaded in the same session.
	restoreNext = "ConfFileTempRpm.htm"
	webPort     = "80"
	// restoreDown bounds the wait for a reboot after a restore: a switch that keeps answering applied the
	// file without one.
	restoreDown = 90 * time.Second
	// statusFields is the number of values per port of gPortInfo: kind, link, state, speed, duplex and
	// flow control.
	statusFields = 6
	// layoutFields is what bcInfo holds: values per port, ports of each medium and the combo flag.
	layoutFields = 4
	// maxFileName is the longest file name the restore form takes.
	maxFileName   = 63
	stateDisabled = "1"
	linkUp        = 1
	snmpOn        = "1"
	snmpOff       = "0"
	defaultUnit   = "1"
)

var (
	// systemFields are hardware, firmware, description, name, location, contact and running time.
	systemFields = regexp.MustCompile(`gSysInfo = new Array\((?:\s*"[^"]*"\s*,){7}`)
	// systemRow is a row of the system information of the T2600G of 2017, such as ["l._RUN_TIME","5 day"].
	systemRow    = regexp.MustCompile(`\["l\._([A-Z_]+)" *, *"([^"]*)"\]`)
	portStatus   = regexp.MustCompile(`gPortInfo = new Array\(([^)]*)\)`)
	portSettings = regexp.MustCompile(`bcListInfo = new Array\(([^)]*)\)`)
	portLayout   = regexp.MustCompile(`bcInfo = new Array\(([^)]*)\)`)
	snmpState    = regexp.MustCompile(
		`gSNMPv3GloConfInfo = new Array\(\s*"[^"]*"\s*,\s*"[^"]*"\s*,\s*"[^"]*"\s*,\s*(\d)`,
	)
	unitValue = regexp.MustCompile(`var unit = \[\s*(\d+)`)
	digits    = regexp.MustCompile(`^\d+$`)
)

// uptime shows the name, model, firmware and running time of the system information page.
func uptime(ctx context.Context, req *action.Request) error {
	return with(ctx, req, func(session *Session) error {
		page, err := session.Get(ctx, infoPage, nil)
		if err != nil {
			return err
		}

		system, err := systemOf(page)
		if err != nil {
			return err
		}

		uniform.PrintSystem(req, system)

		return nil
	})
}

func systemOf(page string) (uniform.System, error) {
	if values := quotedValues(systemFields, page); len(values) == 7 { //nolint:mnd // The fields matched.
		return uniform.System{
			Name: values[3], Model: values[0], Serial: "", Firmware: values[1], Uptime: values[6],
		}, nil
	}

	rows := map[string]string{}
	for _, match := range systemRow.FindAllStringSubmatch(page, -1) {
		rows[match[1]] = match[2]
	}

	if rows["RUN_TIME"] == "" {
		return uniform.System{}, fmt.Errorf("%w: no gSysInfo in the system information page", switches.ErrUnexpected)
	}

	return uniform.System{
		Name: rows["DEVICE_NAME"], Model: rows["HW_VERSION"], Serial: "", Firmware: rows["SW_VERSION"],
		Uptime: rows["RUN_TIME"],
	}, nil
}

// interfaces lists the ports: link and speed from the system information page, state and description from
// the port configuration page.
func interfaces(ctx context.Context, req *action.Request) error {
	return byDialect(ctx, req, func(session *Session, info string) error {
		ports, err := session.interfaces(ctx, info)
		if err != nil {
			return err
		}

		return switches.PrintPorts(ctx, req, ports)
	}, func(cli *tplinknew.CLI) error { return cli.Interfaces(ctx) })
}

// snmp shows the state of the agent of the SNMP global configuration and, when asked, changes it and saves.
func snmp(ctx context.Context, req *action.Request) error {
	state, err := uniform.State(req)
	if err != nil {
		return err
	}

	return byDialect(ctx, req, func(session *Session, _ string) error {
		return session.snmp(ctx, req, state)
	}, func(cli *tplinknew.CLI) error { return cli.SNMP(ctx) })
}

// community adds the read-only community of the configuration when the switch lacks it, through the web of
// 2015 or the console of the T2600G.
func community(ctx context.Context, req *action.Request) error {
	name, err := switches.Community(req, communityLength)
	if err != nil {
		return err
	}

	return byDialect(ctx, req, func(session *Session, _ string) error {
		return session.addCommunity(ctx, req, name)
	}, func(cli *tplinknew.CLI) error { return cli.Community(ctx) })
}

var (
	communityList = regexp.MustCompile(`bcListInfo = new Array\(([^)]*)`)
	communityInfo = regexp.MustCompile(`bcInfo = new Array\(([^)]*)`)
)

// addCommunity adds name read-only with the default view, as the Create button of the community page does,
// and saves.
func (s *Session) addCommunity(ctx context.Context, req *action.Request, name string) error {
	page, err := s.Get(ctx, communityPage, nil)
	if err != nil {
		return err
	}

	if !strings.Contains(page, `name="txt_comName"`) || !strings.Contains(page, `"t_slt_read_only">read-only<`) {
		return fmt.Errorf("%w: the community page is not the expected one; nothing touched", switches.ErrUnexpected)
	}

	access, err := communityAccess(page, name)

	switch {
	case err != nil:
		return err
	case access == webReadOnly:
		req.Printf("%s: the community is already there, read-only", req.Name)

		return nil
	case access != "":
		return fmt.Errorf("%w: the community is there with access %s; nothing touched", switches.ErrUnexpected,
			access)
	}

	_, err = s.Get(ctx, communityPage, web.Values("txt_comname", name, "comRight", webReadOnly, "comView", "0",
		"button", "Add"))
	if err == nil {
		page, err = s.Get(ctx, communityPage, nil)
	}

	if err == nil {
		access, err = communityAccess(page, name)
	}

	if err == nil && access != webReadOnly {
		err = fmt.Errorf("%w: the community page does not list the community read-only after adding it",
			switches.ErrUnexpected)
	}

	if err != nil {
		return err
	}

	req.Printf("%s: community added, read-only", req.Name)

	return switches.SaveConfiguration(ctx, req, s)
}

// communityAccess is the access bcListInfo of the community page gives name, "1" read-only or "2"
// read-write, empty when it is not there. bcInfo starts with the values of each community, name and access
// first, and how many communities there are.
func communityAccess(page, name string) (string, error) {
	info, list := arrayValues(communityInfo, page), arrayValues(communityList, page)
	if len(info) < 2 { //nolint:mnd // Values of each community and how many.
		return "", fmt.Errorf("%w: no bcInfo in the community page", switches.ErrUnexpected)
	}

	size, sizeErr := strconv.Atoi(info[0])
	count, countErr := strconv.Atoi(info[1])

	if sizeErr != nil || countErr != nil || size < 2 || count < 0 || len(list) < size*count {
		return "", fmt.Errorf("%w: bcInfo %s does not fit bcListInfo", switches.ErrUnexpected,
			strings.Join(info, ","))
	}

	for index := range count {
		if list[index*size] == name {
			return list[index*size+1], nil
		}
	}

	return "", nil
}

// ports sets descriptions as the port configuration page does, one port at a time, and saves.
func ports(ctx context.Context, req *action.Request) error {
	return byDialect(ctx, req, func(session *Session, _ string) error {
		return session.describe(ctx, req)
	}, func(cli *tplinknew.CLI) error { return cli.Ports(ctx) })
}

// reboot goes through the console, the one of the newer switches; on the firmware of 2015 telnet has no
// password set and refuses every session.
func reboot(ctx context.Context, req *action.Request) error {
	err := tplinknew.NewCLI(req).Reboot(ctx, webPort)
	if errors.Is(err, tplinknew.ErrNoConsole) {
		return fmt.Errorf("%w; this firmware reboots only from its web, which this function does not use", err)
	}

	return err
}

// byDialect runs onWeb with the system information page on the firmware of 2015 and, on the T2600G of 2017,
// onConsole after logging out of the web: its pages are another design and its console is the one of the
// newer switches.
func byDialect(ctx context.Context, req *action.Request, onWeb func(*Session, string) error,
	onConsole func(*tplinknew.CLI) error,
) error {
	rows := false

	err := with(ctx, req, func(session *Session) error {
		info, err := session.Get(ctx, infoPage, nil)
		if err != nil {
			return err
		}

		if strings.Contains(info, "gSysInfo = {") {
			rows = true

			return nil
		}

		return onWeb(session, info)
	})
	if err != nil || !rows {
		return err
	}

	return onConsole(tplinknew.NewCLI(req))
}

// portRow is a row of the port configuration page, which the web names label and selects as chk_<row>.
type portRow struct {
	label, description, state, speed, flowControl string
	row                                           int
	inLAG                                         bool
}

func (s *Session) interfaces(ctx context.Context, info string) ([]uniform.Port, error) {
	page, err := s.Get(ctx, portPage, nil)
	if err != nil {
		return nil, err
	}

	rows, err := portRows(page)
	if err != nil {
		return nil, err
	}

	status, err := numbers(portStatus, info)
	if err != nil {
		return nil, err
	}

	ports := make([]uniform.Port, 0, len(rows))

	for _, row := range rows {
		port := uniform.Port{
			Connection:  "",
			Name:        row.label,
			Status:      uniform.StatusDown,
			Speed:       "",
			Description: row.description,
		}
		base := (row.row - 1) * statusFields

		switch {
		case row.state == stateDisabled:
			port.Status = uniform.StatusDisabled
		case base+statusFields <= len(status) && status[base+1] == linkUp:
			port.Status = uniform.StatusUp
			port.Speed = linkSpeed(status[base+3], status[base+4])
		}

		ports = append(ports, port)
	}

	return ports, nil
}

// linkSpeed is the speed and duplex codes of gPortInfo as the web shows them.
func linkSpeed(speed, duplex int) string {
	speeds := []string{"10M", "100M", "1000M"}
	duplexes := []string{"Half", "Full"}

	var parts []string

	if speed >= 0 && speed < len(speeds) {
		parts = append(parts, speeds[speed])
	}

	if duplex >= 0 && duplex < len(duplexes) {
		parts = append(parts, duplexes[duplex])
	}

	return strings.Join(parts, " ")
}

// portRows reads bcInfo and bcListInfo: per row, description, state (1 off, 2 on), speed, flow control,
// jumbo and LAG.
func portRows(page string) ([]portRow, error) {
	layout, err := numbers(portLayout, page)
	if err == nil && (len(layout) < layoutFields || layout[0] < layoutFields) {
		err = fmt.Errorf("%w: bcInfo has %d values", switches.ErrUnexpected, len(layout))
	}

	if err != nil {
		return nil, err
	}

	settings, err := values(portSettings, page)
	if err != nil {
		return nil, err
	}

	fields, count := layout[0], layout[1]+layout[2]
	if len(settings) < count*fields {
		return nil, fmt.Errorf("%w: bcListInfo has %d values for %d ports", switches.ErrUnexpected, len(settings),
			count)
	}

	labels := portLabels(layout)
	rows := make([]portRow, 0, count)

	for index := range count {
		base := index * fields
		row := portRow{
			label:       labels[index],
			description: switches.JSONText(settings[base]),
			state:       switches.JSONText(settings[base+1]),
			speed:       switches.JSONText(settings[base+2]),
			flowControl: switches.JSONText(settings[base+3]),
			row:         index + 1,
			inLAG:       switches.JSONText(settings[base+fields-1]) != "0",
		}

		if !digits.MatchString(row.state) || !digits.MatchString(row.speed) || !digits.MatchString(row.flowControl) {
			return nil, fmt.Errorf("%w: bcListInfo row %d is not numeric", switches.ErrUnexpected, row.row)
		}

		rows = append(rows, row)
	}

	return rows, nil
}

// portLabels names the rows as the web does: by number, and with combo ports the second medium of each as
// its port and F (or T), such as 15F.
func portLabels(layout []int) []string {
	first, second := layout[1], layout[2]
	main, other, mark := first, second, "F"

	if second > first {
		main, other, mark = second, first, "T"
	}

	labels := make([]string, 0, first+second)

	for row := 1; row <= first+second; row++ {
		label := strconv.Itoa(row)
		if layout[3] == 1 && row > main {
			label = strconv.Itoa(main-other+row-main) + mark
		}

		labels = append(labels, label)
	}

	return labels
}

// describe validates every line, applies each description with the values the page shows for its port, as
// the page does after selecting it, checks the result in the page and saves.
func (s *Session) describe(ctx context.Context, req *action.Request) error {
	page, err := s.Get(ctx, portPage, nil)
	if err != nil {
		return err
	}

	rows, err := portRows(page)
	if err != nil {
		return err
	}

	changes, err := descriptionChanges(req.Args.Lines(switches.ParamDescriptions), rows)
	if err != nil {
		return err
	}

	for _, change := range changes {
		// The page builds this address by hand, with spaces as %20 and the other characters it allows as
		// they are.
		_, err = s.web.Get(ctx, fmt.Sprintf("%s?txt_ipaddr=&state=%s&spd=%s&flowctrl=%s&chk_%d=1&submit=Apply"+
			"&_tid_=%s&t_port_name=%s", portPage, change.state, change.speed, change.flowControl, change.row, s.tid,
			strings.ReplaceAll(change.description, " ", "%20")))
		if err != nil {
			return err
		}
	}

	page, err = s.Get(ctx, portPage, nil)
	if err == nil {
		rows, err = portRows(page)
	}

	if err != nil {
		return err
	}

	err = checkDescriptions(req, changes, rows)
	if err != nil {
		return err
	}

	return switches.SaveConfiguration(ctx, req, s)
}

// descriptionChanges returns the rows to change, with description holding the new text.
func descriptionChanges(lines []string, rows []portRow) ([]portRow, error) {
	byLabel := make(map[string]portRow, len(rows))
	for _, row := range rows {
		byLabel[row.label] = row
	}

	changes := make([]portRow, 0, len(lines))

	for _, entry := range lines {
		name, description, err := tplinknew.PortDescription(entry)
		if err != nil {
			return nil, err
		}

		row, found := byLabel[name]
		if !found {
			return nil, fmt.Errorf("%w: port %q is not one interfaces lists", action.ErrArguments, name)
		}

		if row.inLAG {
			return nil, fmt.Errorf("%w: port %s is in a LAG, whose ports the web gives no description",
				action.ErrArguments, name)
		}

		row.description = description
		changes = append(changes, row)
	}

	if len(changes) == 0 {
		return nil, fmt.Errorf("%w: no PORT|text lines", action.ErrArguments)
	}

	return changes, nil
}

func checkDescriptions(req *action.Request, changes, rows []portRow) error {
	var wrong []string

	for _, change := range changes {
		shown := rows[change.row-1].description
		req.Printf("%s: %s: %q", req.Name, change.label, shown)

		if shown != change.description {
			wrong = append(wrong, change.label)
		}
	}

	if len(wrong) > 0 {
		return fmt.Errorf("%w: ports %s do not show the new description; not saved", switches.ErrUnexpected,
			strings.Join(wrong, ", "))
	}

	return nil
}

func (s *Session) snmp(ctx context.Context, req *action.Request, state string) error {
	page, err := s.Get(ctx, snmpPage, nil)
	if err != nil {
		return err
	}

	match := snmpState.FindStringSubmatch(page)
	if match == nil {
		return fmt.Errorf("%w: no SNMP state in the global configuration page; nothing touched",
			switches.ErrUnexpected)
	}

	want := map[string]string{uniform.StateEnable: snmpOn, uniform.StateDisable: snmpOff}[state]
	if want != "" && match[1] != want {
		// What the Apply button of the state sends.
		_, err = s.Get(ctx, snmpPage, web.Values("snmpState", want, "button", "stateSubmit"))
		if err == nil {
			page, err = s.Get(ctx, snmpPage, nil)
		}

		if err != nil {
			return err
		}

		match = snmpState.FindStringSubmatch(page)
		if len(match) < 2 || match[1] != want {
			return fmt.Errorf("%w: the agent did not change; not saved", switches.ErrUnexpected)
		}

		err = switches.SaveConfiguration(ctx, req, s)
		if err != nil {
			return err
		}
	}

	shown := "disabled"
	if match[1] == snmpOn {
		shown = "enabled"
	}

	req.Printf("%s: SNMP agent %s", req.Name, shown)

	return nil
}

// restore uploads the file with the Restore Config form and loads the page that applies it, then tells
// whether the switch rebooted.
func restore(ctx context.Context, req *action.Request) error {
	return restoreWaiting(ctx, req, restoreDown)
}

func restoreWaiting(ctx context.Context, req *action.Request, down time.Duration) error {
	name := filepath.Base(req.Args.String(uniform.ParamFile))
	if !strings.HasSuffix(name, ".cfg") || len(name) > maxFileName {
		return fmt.Errorf("%w: the switch takes only .cfg files of names up to %d bytes, as backup saves them",
			action.ErrArguments, maxFileName)
	}

	data, err := uniform.ReadRestore(req)
	if err != nil {
		return err
	}

	if !isConfiguration(data) {
		return fmt.Errorf("%w: %s is not a configuration of these switches, which starts with %s and its model; "+
			"nothing sent", action.ErrArguments, name, configMark)
	}

	return switches.Ending(ctx, req, Family(), func(session *Session) error {
		err := session.restore(ctx, req, name, data)
		if err != nil {
			return err
		}

		return session.applied(ctx, req, down)
	})
}

// applied waits up to down for the switch to reboot with the restored file and then to come back; one that keeps
// answering applied it without, and the session ends here.
func (s *Session) applied(ctx context.Context, req *action.Request, down time.Duration) error {
	host, port := tplinknew.Endpoint(req.Address(), webPort)

	gone, err := reach.Down(ctx, host, port, down)
	if errors.Is(err, reach.ErrTimeout) {
		req.Printf("%s: still answering after %s: the switch applied the file without rebooting", req.Name, down)

		return s.Logout(ctx)
	}

	if err != nil {
		return fmt.Errorf("%s: %w", req.Name, err)
	}

	req.Printf("%s: rebooting to apply the file: off the network after %s", req.Name, gone.Round(time.Second))

	back, err := reach.Up(ctx, host, port, switches.RebootUp)
	if err != nil {
		return fmt.Errorf("%s did not come back: %w", req.Name, err)
	}

	req.Printf("%s: back after %s", req.Name, (gone + back).Round(time.Second))

	return nil
}

func (s *Session) restore(ctx context.Context, req *action.Request, name string, data []byte) error {
	page, err := s.Get(ctx, restorePage, nil)
	if err != nil {
		return err
	}

	if !strings.Contains(page, restoreAction) || !strings.Contains(page, `name="filename"`) {
		return fmt.Errorf("%w: the restore form is not the expected one; nothing sent", switches.ErrUnexpected)
	}

	req.Printf("%s: uploading %s (%d bytes, %s)", req.Name, name, len(data), time.Now().Format(time.TimeOnly))

	response, err := s.web.PostMultipart(ctx, withToken(restoreAction, s.tid), restoreParts(page, name, data, s.tid),
		web.Timeout(uploadTimeout))
	if err != nil {
		return err
	}

	if !response.Success() {
		return fmt.Errorf("%w: the restore answers HTTP %d %s", switches.ErrUnexpected, response.Status,
			switches.Brief(response.Text(), briefLength))
	}

	answered := switches.OneLine(response.Text())
	req.Printf("%s: answer: %s", req.Name, strings.Join(answer.FindAllString(answered, answerParts), " "))

	next := restoreNext
	if match := nextLocation.FindStringSubmatch(answered); match != nil {
		next = match[1]
	}

	req.Printf("%s: loading %s (%s)", req.Name, next, time.Now().Format(time.TimeOnly))

	response, err = s.web.Get(ctx, withToken("/userRpm/"+next, s.tid), web.Timeout(uploadTimeout))
	if err != nil {
		// The switch may drop the connection as it applies the file or reboots; the wait tells.
		req.Printf("%s: %s: %v", req.Name, next, err)

		return nil
	}

	if !response.Success() {
		return fmt.Errorf("%w: %s, which applies the file, answers HTTP %d %s", switches.ErrUnexpected, next,
			response.Status, switches.Brief(response.Text(), briefLength))
	}

	printLines(req, response.Text())

	return nil
}

// restoreParts is the form the browser sends: the unit when the page has one (T2600G), the file, the
// submit button when it has a name, and the _tid_ every form gets.
func restoreParts(page, name string, data []byte, tid string) []web.Part {
	before, after := web.Form{}, web.Form{}

	if strings.Contains(page, `name="unit"`) {
		unit := defaultUnit
		if match := unitValue.FindStringSubmatch(page); match != nil {
			unit = match[1]
		}

		before.Add("unit", unit)
	}

	if strings.Contains(page, `name="Upgrade"`) {
		after.Add("Upgrade", "Restore Config")
	}

	after.Add(tidField, tid)

	return slices.Concat(before.Parts(), []web.Part{web.FileData("filename", name, data)}, after.Parts())
}

// values returns the elements of the JavaScript array pattern captures.
func values(pattern *regexp.Regexp, page string) ([]json.RawMessage, error) {
	match := pattern.FindStringSubmatch(page)
	if match == nil {
		return nil, fmt.Errorf("%w: no %s in the page", switches.ErrUnexpected, strings.Fields(pattern.String())[0])
	}

	var elements []json.RawMessage

	err := json.Unmarshal([]byte("["+match[1]+"]"), &elements)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %w", switches.ErrUnexpected, strings.Fields(pattern.String())[0], err)
	}

	return elements, nil
}

// numbers returns the integers of the JavaScript array pattern captures.
func numbers(pattern *regexp.Regexp, page string) ([]int, error) {
	elements, err := values(pattern, page)
	if err != nil {
		return nil, err
	}

	result := make([]int, 0, len(elements))

	for _, element := range elements {
		number, convErr := strconv.Atoi(strings.TrimSpace(string(element)))
		if convErr != nil {
			return nil, fmt.Errorf("%w: %s is not a number", switches.ErrUnexpected, element)
		}

		result = append(result, number)
	}

	return result, nil
}
