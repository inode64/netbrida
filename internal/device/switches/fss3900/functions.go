package fss3900

import (
	"bytes"
	"context"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/device/switches"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/transport/web"
)

const (
	webPort       = "80"
	rebootTimeout = 30 * time.Second
	fileTimeout   = 180 * time.Second
	consolePause  = 3 * time.Second
	// showVersion ends with the uptime and the current time: the console has no show clock, which 2.2.0F
	// answers with Too many parameters.
	showVersion = "show version"
	// privileged enters privileged mode; leave, sent twice, leaves it and then the console.
	privileged = "enable"
	leave      = "exit"
	// configFile is the file config.asp exports and imports; an imported file must carry the name.
	configFile = "startup-config"
	// descriptionLimit is the maxlength of the description fields of description.asp.
	descriptionLimit = 128
	// maxPorts bounds the arrays read from a page.
	maxPorts    = 1024
	briefLength = 160
)

var (
	// arrayValue is one name[index]="value"; assignment of the pages.
	arrayValue = regexp.MustCompile(`(\w+)\[(\d+)\]="((?:[^"\\]|\\.)*)"`)
	// pageVariable is one var name="text" or var name=number of the pages.
	pageVariable = regexp.MustCompile(`var (\w+)\s*=\s*(?:"([^"]*)"|(\d+))\s*;`)
	// sysName is assigned twice in nameconfig.asp: the default and then the host name.
	sysName = regexp.MustCompile(`sysname\s*=\s*"((?:[^"\\]|\\.)*)"`)
	// currentTime is the line of show version with the clock; the Compiled line before it has a date too.
	currentTime = regexp.MustCompile(`(?im)^.*\bcurrent time\b.*$`)
	snmpRunning = regexp.MustCompile(`(?m)^snmp server is (.*?)\s*$`)
)

// Specs returns the FS S3900 functions.
func Specs() []*action.Spec {
	family := switches.FSS3900

	return []*action.Spec{
		switches.BackupSpec(family, backup),
		switches.RestoreSpec(family, restore),
		switches.InterfacesSpec(family, interfaces),
		switches.UptimeSpec(family, uptime),
		switches.ClockSpec(family, func(ctx context.Context, req *action.Request) error {
			return switches.ConsoleClock(ctx, req, showVersion, func(ctx context.Context) (string, error) {
				transcript, err := switches.Transcript(ctx, req, []string{privileged, showVersion, leave, leave},
					"", consolePause)
				if err != nil {
					return "", err
				}

				return clockLine(transcript)
			})
		}),
		switches.SNMPSpec(family, snmp),
		switches.PortsSpec(family, ports),
		switches.PortStateSpec(family, portState),
		switches.RebootSpec(family, reboot),
	}
}

// clockLine is the line of the current time in the answer to show version, so that the date the firmware was
// compiled is never taken for the clock.
func clockLine(transcript string) (string, error) {
	line := currentTime.FindString(transcript)
	if line == "" {
		return "", fmt.Errorf("%w: no current time in show version: %s", uniform.ErrNoClock,
			switches.Brief(transcript, briefLength))
	}

	return line, nil
}

// interfaces reads Interface State (intfstate.asp): intfenable is the administrative state and intfproto
// the link.
func interfaces(ctx context.Context, req *action.Request) error {
	return with(ctx, req, func(session *Session) error {
		page, err := session.web.Get(ctx, "/intfstate.asp")
		if err != nil {
			return err
		}

		table := columns(page.Text())

		names := table["intfname"]
		if len(names) == 0 {
			return fmt.Errorf("%w: no interfaces in intfstate.asp", switches.ErrUnexpected)
		}

		list := make([]uniform.Port, 0, len(names))

		for index, name := range names {
			port := uniform.Port{
				Connection: "",
				Name:       name, Status: uniform.StatusDown, Speed: "",
				Description: strings.TrimSpace(cell(table, "description", index)),
			}

			switch {
			case cell(table, "intfenable", index) == "down":
				port.Status = uniform.StatusDisabled
			case cell(table, "intfproto", index) == "up":
				port.Status = uniform.StatusUp
				port.Speed = strings.TrimSpace(cell(table, "speed", index) + " " + cell(table, "fullhalf", index))
			}

			list = append(list, port)
		}

		return switches.PrintPorts(ctx, req, list)
	})
}

// columns collects the name[index]="value" assignments of a page, one slice per name.
func columns(page string) map[string][]string {
	table := map[string][]string{}
	unescape := strings.NewReplacer(`\"`, `"`, `\\`, `\`)

	for _, match := range arrayValue.FindAllStringSubmatch(page, -1) {
		index, err := strconv.Atoi(match[2])
		if err != nil || index >= maxPorts {
			continue
		}

		column := table[match[1]]
		for len(column) <= index {
			column = append(column, "")
		}

		column[index] = unescape.Replace(match[3])
		table[match[1]] = column
	}

	return table
}

func cell(table map[string][]string, name string, index int) string {
	if index < len(table[name]) {
		return table[name][index]
	}

	return ""
}

// uptime reads System Running Information (systemstate.asp) and the host name from nameconfig.asp. The page
// labels bootStrapVersion Firmware Version (2.2.0F Build ...) and iosVersion the BIOS.
func uptime(ctx context.Context, req *action.Request) error {
	return with(ctx, req, func(session *Session) error {
		state, err := session.web.Get(ctx, "/systemstate.asp")
		if err != nil {
			return err
		}

		names, err := session.web.Get(ctx, "/nameconfig.asp")
		if err != nil {
			return err
		}

		values := map[string]string{}
		for _, match := range pageVariable.FindAllStringSubmatch(state.Text(), -1) {
			values[match[1]] = match[2] + match[3]
		}

		if values["runDays"] == "" {
			return fmt.Errorf("%w: no running time in systemstate.asp", switches.ErrUnexpected)
		}

		info := uniform.System{
			Name: "", Model: values["devicetype"], Serial: "", Firmware: values["bootStrapVersion"],
			Uptime: fmt.Sprintf("%s days, %s hours, %s minutes, %s seconds", values["runDays"], values["runHrs"],
				values["runMins"], values["runSecs"]),
		}

		if all := sysName.FindAllStringSubmatch(names.Text(), -1); len(all) > 0 {
			info.Name = all[len(all)-1][1]
		}

		uniform.PrintSystem(req, info)

		return nil
	})
}

// snmp only shows the agent: neither the web (snmpcom.asp manages communities) nor the CLI reference of the
// S3900 has a switch for it, so enabling or disabling it would mean adding or deleting communities.
func snmp(ctx context.Context, req *action.Request) error {
	state, err := uniform.State(req)
	if err != nil {
		return err
	}

	if state != uniform.StateShow {
		return fmt.Errorf("%w: the FS S3900 has no switch for its SNMP agent, which answers while it has "+
			"a community; snmp only shows it", action.ErrUnsupported)
	}

	// show snmp needs privileged mode; paging off so the statistics do not wait for a key.
	transcript, err := switches.Transcript(ctx, req,
		[]string{privileged, "terminal length 0", "show snmp", leave, leave}, "", consolePause)
	if err != nil {
		return err
	}

	enabled, text, err := agentState(transcript)
	if err != nil {
		return err
	}

	shown := "disabled"
	if enabled {
		shown = "enabled"
	}

	req.Printf("%s: SNMP %s (%s)", req.Name, shown, text)

	return nil
}

// agentState reads the first line of show snmp, "snmp server is running" while the agent answers.
func agentState(transcript string) (bool, string, error) {
	match := snmpRunning.FindStringSubmatch(transcript)
	if match == nil {
		return false, "", fmt.Errorf("%w: no SNMP state in the console answer (does enable need a password?)",
			switches.ErrUnexpected)
	}

	return match[1] == "running", match[0], nil
}

// change is the description to give one port.
type change struct{ port, text string }

// ports submits the form of Port Description (description.asp) as the browser does: every port with its id,
// the description only of the ports that change, and a flag per port saying which ones do. The web refuses
// a ? in a description and the field takes 128 characters.
func ports(ctx context.Context, req *action.Request) error {
	lines := req.Args.Lines(switches.ParamDescriptions)
	changes := make([]change, 0, len(lines))

	for _, line := range lines {
		port, text, err := switches.Port(line)
		if err != nil {
			return err
		}

		if len(text) > descriptionLimit || strings.Contains(text, "?") {
			return fmt.Errorf("%w: the description of %s takes up to %d characters without ?", action.ErrArguments,
				port, descriptionLimit)
		}

		changes = append(changes, change{port: strings.ToLower(port), text: text})
	}

	return with(ctx, req, func(session *Session) error {
		err := session.describe(ctx, req, changes)
		if err != nil {
			return err
		}

		err = session.Save(ctx)
		if err != nil {
			return fmt.Errorf("save: %w", err)
		}

		req.Printf("%s: configuration saved", req.Name)

		return nil
	})
}

func (s *Session) describe(ctx context.Context, req *action.Request, changes []change) error {
	page, err := s.web.Get(ctx, "/description.asp")
	if err != nil {
		return err
	}

	table := columns(page.Text())
	names := table["ifName"]

	wanted := map[string]string{}

	for _, item := range changes {
		if !slices.Contains(names, item.port) {
			return fmt.Errorf("%w: %s has no port %s (it has %s)", action.ErrArguments, req.Name, item.port,
				strings.Join(names, " "))
		}

		wanted[item.port] = item.text
	}

	form := web.Values("portnum", strconv.Itoa(len(names)))

	for index, name := range names {
		number := strconv.Itoa(index + 1)
		form.Add("deviceid"+number, cell(table, "deviceid", index))

		// Unchanged fields are disabled by the page, so the browser leaves them out.
		if text, changed := wanted[name]; changed {
			form.Add("description"+number, text)
		}
	}

	for index, name := range names {
		flag := "disable"
		if _, changed := wanted[name]; changed {
			flag = "enable"
		}

		form.Add("flag"+strconv.Itoa(index+1), flag)
	}

	response, err := s.web.Post(ctx, "/goform/Descriptionconfig", form, web.Referer(s.web.URL("/description.asp")))
	if err != nil {
		return err
	}

	err = outcome(response)
	if err != nil {
		return err
	}

	return s.checkDescriptions(ctx, req, changes)
}

// checkDescriptions reads description.asp again; the switch pads descriptions with spaces.
func (s *Session) checkDescriptions(ctx context.Context, req *action.Request, changes []change) error {
	page, err := s.web.Get(ctx, "/description.asp")
	if err != nil {
		return err
	}

	table := columns(page.Text())

	for _, item := range changes {
		index := slices.Index(table["ifName"], item.port)
		now := strings.TrimSpace(cell(table, "description", index))

		req.Printf("%s: %s %q", req.Name, item.port, now)

		if now != item.text {
			return fmt.Errorf("%w: %s has %q, not %q", switches.ErrUnexpected, item.port, now, item.text)
		}
	}

	return nil
}

// backup exports the startup configuration as Export of config.asp does.
func backup(ctx context.Context, req *action.Request) error {
	return with(ctx, req, func(session *Session) error {
		response, err := session.web.Post(ctx, "/goform/BackupConfigFile", web.Values("file_name", configFile),
			web.Referer(session.web.URL("/config.asp")), web.Timeout(fileTimeout))
		if err != nil {
			return err
		}

		if !response.Success() || len(bytes.TrimSpace(response.Body)) == 0 || webPage(response.Body) {
			return fmt.Errorf("%w: the export answers HTTP %d %s", switches.ErrUnexpected, response.Status,
				switches.Brief(response.Text(), briefLength))
		}

		path, err := uniform.SaveBackup(req, "-"+configFile, response.Body)
		if err != nil {
			return err
		}

		req.Printf("%s: %s -> %s (%d bytes)", req.Name, configFile, path, len(response.Body))

		return nil
	})
}

func webPage(data []byte) bool { return bytes.HasPrefix(bytes.TrimSpace(data), []byte("<")) }

// restore imports the file as startup-config, as Import of config.asp does. The switch reads it only when
// it starts: reboot applies it, and saving before that would write the running configuration over it.
func restore(ctx context.Context, req *action.Request) error {
	data, err := uniform.ReadRestore(req)
	if err != nil {
		return err
	}

	if webPage(data) {
		return fmt.Errorf("%w: %s is a web page, not a configuration", action.ErrArguments,
			req.Args.String(uniform.ParamFile))
	}

	parts := []web.Part{
		{Name: "file_name", Value: configFile, Path: "", File: "", Data: nil},
		web.FileData("attachfile", configFile, data),
	}

	return with(ctx, req, func(session *Session) error {
		response, err := session.web.PostMultipart(ctx, "/goform/UpdateConfigFile", parts,
			web.Referer(session.web.URL("/config.asp")), web.Timeout(fileTimeout))
		if err != nil {
			return err
		}

		err = outcome(response)
		if err != nil {
			return err
		}

		req.Printf("%s: %d bytes imported as %s: HTTP %d. The switch applies it at its next start: run reboot, "+
			"without saving first", req.Name, len(data), configFile, response.Status)

		return nil
	})
}

// reboot submits Reboot (restart.asp), which does not save, and waits for the web to leave and come back.
// The session dies with the switch, so there is no logout.
func reboot(ctx context.Context, req *action.Request) error {
	conn, err := switches.Open(ctx, req, Family())
	if err != nil {
		return err
	}

	session, isFS := conn.Session.(*Session)
	if !isFS {
		return fmt.Errorf("%w: not an FS S3900 session", switches.ErrUnexpected)
	}

	response, err := session.web.Post(ctx, "/goform/RebootDevice", web.Values("Kerry", "GC"),
		web.Referer(session.web.URL("/restart.asp")), web.Timeout(rebootTimeout))
	if err != nil {
		// The switch may close the connection as it goes down; waiting tells.
		req.Printf("%s: reboot (%s): %v", req.Name, time.Now().Format(time.TimeOnly), err)
	} else {
		err = outcome(response)
		if err != nil {
			_ = conn.Close(ctx) //nolint:errcheck // The refusal is the error to report.

			return err
		}

		req.Printf("%s: reboot (%s): HTTP %d", req.Name, time.Now().Format(time.TimeOnly), response.Status)
	}

	return switches.WaitBack(ctx, req, webPort)
}

// with opens a session, runs work and logs out.
func with(ctx context.Context, req *action.Request, work func(*Session) error) error {
	return switches.WithSession(ctx, req, Family(), work)
}
