package camera

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/transport/web"
)

// Calls of the Dahua HTTP API (DAHUA HTTP API FOR IPC 1.40, sections 9.2.1 and 9.8), each answering
// key=value lines.
const (
	dahuaType    = "/cgi-bin/magicBox.cgi?action=getDeviceType"
	dahuaName    = "/cgi-bin/magicBox.cgi?action=getMachineName"
	dahuaVersion = "/cgi-bin/magicBox.cgi?action=getSoftwareVersion"
	dahuaSerial  = "/cgi-bin/magicBox.cgi?action=getSerialNo"
	// dahuaTime answers "result=2011-7-3 21:02:32", the local time of the camera.
	dahuaTime = "/cgi-bin/global.cgi?action=getCurrentTime"
	// dahuaConfig reads (getConfig&name=NTP) and sets (setConfig&NTP.Enable=true) the configuration tables of
	// sections 5.8 and 9.3; dahuaSetTime takes the time as getCurrentTime gives it, the space as %20 (9.2.2).
	// Both answer OK or ERROR.
	dahuaConfig  = "/cgi-bin/configManager.cgi?action="
	dahuaSetTime = "/cgi-bin/global.cgi?action=setCurrentTime&time="
)

// Values of the Dahua tables: NTP.TimeZone 1 is GMT+01:00; a Locales.DST Week of -1 is the last week of the
// month, and its Day then the weekday, 0 being Sunday.
const (
	dahuaZone     = "1"
	dahuaLastWeek = "-1"
	dahuaSunday   = "0"
	dahuaAnswerOK = "OK"
)

// dahua reads a Dahua camera or recorder, which asks for HTTP Digest on every call.
type dahua struct {
	req *action.Request
}

// errNoDahua is the answer of something that asks for no login and is no Dahua device.
var errNoDahua = fmt.Errorf("%w: %s gave no device type", errUnexpected, dahuaType)

func (d *dahua) check(ctx context.Context) error {
	text, err := digestGet(ctx, d.req, dahuaType)
	if err == nil && !strings.HasPrefix(strings.TrimSpace(text), "type=") {
		err = errNoDahua
	}

	return err
}

func (d *dahua) system(ctx context.Context) (uniform.System, error) {
	values := map[string]string{}

	// The device type comes first: a refused password stops there, after a single attempt. The serial number
	// only helps: a firmware without getSerialNo still shows the rest.
	for _, path := range []string{dahuaType, dahuaName, dahuaSerial, dahuaVersion} {
		text, err := digestGet(ctx, d.req, path)
		if path == dahuaSerial && errors.Is(err, errUnexpected) {
			continue
		}

		if err != nil {
			return uniform.System{}, err
		}

		for line := range strings.Lines(text) {
			key, value, found := strings.Cut(line, "=")
			if found {
				values[strings.TrimSpace(key)] = strings.TrimSpace(value)
			}
		}
	}

	if values["type"] == "" {
		return uniform.System{}, errNoDahua
	}

	return uniform.System{
		Name: values["name"], Model: values["type"], Serial: values["sn"], Firmware: values["version"], Uptime: "",
	}, nil
}

func (d *dahua) clock(ctx context.Context) (uniform.Answer, error) {
	return digestClock(ctx, d.req, dahuaTime)
}

// setTime takes the time by NTP from server in Central European time and sets the clock to this host's.
func (d *dahua) setTime(ctx context.Context, server string) (time.Time, error) {
	_, err := d.timeSettings(ctx, "before")
	if err != nil {
		return time.Time{}, err
	}

	ntp := web.Values("NTP.Enable", "true", "NTP.Address", server, "NTP.Port", strconv.Itoa(ntpPort),
		"NTP.TimeZone", dahuaZone)
	for _, settings := range []web.Form{ntp, dahuaSummerTime()} {
		err = d.set(ctx, dahuaConfig+"setConfig&"+settings.Encode())
		if err != nil {
			return time.Time{}, err
		}
	}

	now := hostNow()

	err = d.set(ctx, dahuaSetTime+now.Format("2006-1-2")+"%20"+now.Format(time.TimeOnly))
	if err != nil {
		return time.Time{}, err
	}

	have, err := d.timeSettings(ctx, "after")
	if err != nil {
		return time.Time{}, err
	}

	if rule := uniform.CompareRule(ntp, have); len(rule.Differs) > 0 {
		return time.Time{}, fmt.Errorf("%w: %s: %s", errUnexpected, d.req.Name, strings.Join(rule.Differs, "; "))
	}

	return now, nil
}

// dahuaSummerTime is the Locales table of Central European summer time.
func dahuaSummerTime() web.Form {
	form := web.Values("Locales.DSTEnable", "true")

	for index, edge := range summerEdges() {
		prefix := [2]string{"Locales.DSTStart.", "Locales.DSTEnd."}[index]
		form = append(form, web.Values(prefix+"Month", strconv.Itoa(edge.month), prefix+"Week", dahuaLastWeek,
			prefix+"Day", dahuaSunday, prefix+"Hour", strconv.Itoa(edge.hour), prefix+"Minute", "0")...)
	}

	return form
}

// set sends a setting, which the camera answers with OK or ERROR.
func (d *dahua) set(ctx context.Context, path string) error {
	text, err := digestGet(ctx, d.req, path)
	if err != nil {
		return err
	}

	if strings.TrimSpace(text) != dahuaAnswerOK {
		return fmt.Errorf("%w: %s answered %.200q", errUnexpected, path, text)
	}

	return nil
}

// rule compares NTP.TimeZone and the Locales table with those setTime sets. A Locales table set by date, as the
// cameras come, holds one year's dates: it differs in its Week, and in its Month or Day when they are not the
// rule's.
func (d *dahua) rule(ctx context.Context) (uniform.Rule, error) {
	have, err := d.timeSettings(ctx, "")
	if err != nil {
		return uniform.Rule{}, err
	}

	return uniform.CompareRule(append(web.Values("NTP.TimeZone", dahuaZone), dahuaSummerTime()...), have), nil
}

// timeSettings reads both tables in order. Only time shows the raw settings before and after the change.
func (d *dahua) timeSettings(ctx context.Context, when string) (map[string]string, error) {
	have := map[string]string{}

	for _, table := range []string{"NTP", "Locales"} {
		pairs, err := d.table(ctx, table)
		if err != nil {
			return nil, err
		}

		if when != "" {
			d.req.Printf("%s: %s: %s %s", d.req.Name, when, table, strings.Join(pairs, " "))
		}

		for _, pair := range pairs {
			key, value, _ := strings.Cut(pair, "=")
			have[table+"."+key] = value
		}
	}

	return have, nil
}

// table reads a configuration table as its Key=Value pairs, without the table. prefix.
func (d *dahua) table(ctx context.Context, name string) ([]string, error) {
	text, err := digestGet(ctx, d.req, dahuaConfig+"getConfig&name="+name)
	if err != nil {
		return nil, err
	}

	var pairs []string

	for line := range strings.Lines(text) {
		if pair := strings.TrimPrefix(strings.TrimSpace(line), "table."+name+"."); pair != "" {
			pairs = append(pairs, pair)
		}
	}

	return pairs, nil
}
