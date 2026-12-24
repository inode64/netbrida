package qnap

import (
	"cmp"
	"context"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/nas"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/transport/web"
)

// Calls of the QTS web API, which answer XML. Each takes the session id as sid.
const (
	authLogin  = "/cgi-bin/authLogin.cgi"
	authLogout = "/cgi-bin/authLogout.cgi"
	manaReq    = "/cgi-bin/management/manaRequest.cgi"
	chartReq   = "/cgi-bin/management/chartReq.cgi"
	qsmart     = "/cgi-bin/disk/qsmart.cgi"
	sysReq     = "/cgi-bin/sys/sysRequest.cgi"
	// healthGood is the overall state of a NAS without problems.
	healthGood = "good"
	// volumeOK is the status of a volume that works; any other is raised.
	volumeOK = "0"
	smartOK  = "OK"
	failed   = "1"
)

var (
	// errLogin reports credentials the NAS refused.
	errLogin = errors.New("login refused")
	// errUnexpected reports an answer this package does not understand.
	errUnexpected = errors.New("unexpected answer from the NAS")
)

// fields are the elements of one level of an answer, by name, with their text trimmed.
type fields map[string]string

func (f *fields) UnmarshalXML(decoder *xml.Decoder, start xml.StartElement) error {
	var level struct {
		Items []struct {
			XMLName xml.Name `xml:""`
			Text    string   `xml:",chardata"`
		} `xml:",any"`
	}

	err := decoder.DecodeElement(&level, &start)
	if err != nil {
		return fmt.Errorf("decode %s: %w", start.Name.Local, err)
	}

	*f = fields{}
	for _, item := range level.Items {
		(*f)[item.XMLName.Local] = strings.TrimSpace(item.Text)
	}

	return nil
}

// answer is the envelope of every QTS answer: the model and firmware come with each one.
type answer struct {
	Model struct {
		DisplayModelName string `xml:"displayModelName"`
		ModelName        string `xml:"modelName"`
	} `xml:"model"`
	Firmware struct {
		Version string `xml:"version"`
		Number  string `xml:"number"`
		Build   string `xml:"build"`
	} `xml:"firmware"`
	AuthPassed  string `xml:"authPassed"`
	AuthSid     string `xml:"authSid"`
	Hostname    string `xml:"hostname"`
	DiskWarning string `xml:"HDTempWarnT"`
	Own         struct {
		Root       fields `xml:"root"`
		Health     string `xml:"sysHealth>status"`
		NewVersion string `xml:"newVersion"`
	} `xml:"func>ownContent"`
	Volumes []struct {
		Label  string `xml:"volumeLabel"`
		Kind   string `xml:"volumeStat"`
		Status string `xml:"volumeStatus"`
		Value  string `xml:"volumeValue"`
	} `xml:"volumeList>volume"`
	Uses []struct {
		Value string `xml:"volumeValue"`
		Total string `xml:"total_size"`
		Free  string `xml:"free_size"`
	} `xml:"volumeUseList>volumeUse"`
	Disks []struct {
		Status      string `xml:"Disk_Status"`
		Number      string `xml:"HDNo"`
		Health      string `xml:"Health"`
		Capacity    string `xml:"Capacity"`
		Model       string `xml:"Model"`
		Temperature string `xml:"Temperature>oC"`
		TempAlert   string `xml:"temp_alert"`
	} `xml:"Disk_Info>entry"`
}

// firmware writes the firmware as QTS shows it, such as "QTS 4.5.4.2374 Build 20230416".
func (a *answer) firmware() string {
	if a.Firmware.Version == "" {
		return ""
	}

	text := "QTS " + a.Firmware.Version
	if a.Firmware.Number != "" {
		text += "." + a.Firmware.Number
	}

	if a.Firmware.Build != "" {
		text += " Build " + a.Firmware.Build
	}

	return text
}

func (a *answer) model() string { return cmp.Or(a.Model.DisplayModelName, a.Model.ModelName) }

// api is a session with the QTS web API.
type api struct {
	req     *action.Request
	session *web.Session
	sid     string
}

// webOnly refuses a NAS without a password of its own: the global one belongs to the switches, and a refused
// login counts against the address in the Network Access Protection of QTS.
func webOnly(req *action.Request) error {
	if !req.Device.OwnPassword() {
		return fmt.Errorf("%w: %s logs in to its web only with a password of its own in the configuration",
			action.ErrUnsupported, req.Name)
	}

	return nil
}

// withAPI logs in, runs work and logs out, also when work fails. A logout that fails is told and no more: what
// work read is what matters, and QTS ends the session by itself.
func withAPI(ctx context.Context, req *action.Request, work func(api *api) error) error {
	err := webOnly(req)
	if err != nil {
		return err
	}

	api := &api{req: req, session: nil, sid: ""}

	err = api.login(ctx)
	if err != nil {
		return err
	}

	err = action.Logout(ctx, work(api), api.logout)
	if errors.Is(err, action.ErrLogout) {
		req.Printf("%s: %v", req.Name, err)

		return nil
	}

	return err
}

// login opens a session over HTTPS only: QTS takes the password in base64, which is no protection.
func (a *api) login(ctx context.Context) error {
	password, err := a.req.Password()
	if err != nil {
		return err
	}

	a.session, err = web.NewWithTLS(a.req.Address(), a.req.Device.TLS.CAFile, a.req.Device.TLS.SkipVerify)
	if err != nil {
		return err
	}

	a.session.UseHTTPS()

	encoded := base64.StdEncoding.EncodeToString([]byte(password))
	a.req.Masker.Add(encoded, "<PASSWORD>")

	response, err := a.session.Post(ctx, authLogin, web.Values("user", a.req.User(), "pwd", encoded))
	if err != nil {
		return err
	}

	login, err := decode(response)
	if err != nil {
		return err
	}

	if login.AuthPassed != "1" || login.AuthSid == "" {
		return fmt.Errorf("%w: %s (%s) refused %s and its password", errLogin, a.req.Name, a.req.Family,
			a.req.User())
	}

	a.sid = login.AuthSid
	a.req.Masker.Add(a.sid, "<SID>")

	return nil
}

func (a *api) logout(ctx context.Context) error {
	_, err := a.session.Get(ctx, authLogout, web.Query(web.Values("sid", a.sid)))

	return err
}

// get asks for path with query and the session id, and decodes the answer.
func (a *api) get(ctx context.Context, path string, query ...string) (*answer, error) {
	response, err := a.session.Get(ctx, path, web.Query(web.Values(append(query, "sid", a.sid)...)))
	if err != nil {
		return nil, err
	}

	result, err := decode(response)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}

	// An expired or refused session answers authPassed 0 with nothing else.
	if result.AuthPassed == "0" {
		return nil, fmt.Errorf("%w: %s refused the session", errUnexpected, path)
	}

	return result, nil
}

func decode(response *web.Response) (*answer, error) {
	if response.Status != http.StatusOK {
		return nil, fmt.Errorf("%w: status %d", errUnexpected, response.Status)
	}

	result := new(answer)

	err := xml.Unmarshal(response.Body, result)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", errUnexpected, err)
	}

	return result, nil
}

func (a *api) sysinfo(ctx context.Context) (*answer, error) {
	return a.get(ctx, manaReq, "subfunc", "sysinfo", "hd", "no", "multicpu", "1")
}

// check logs in and out, read only.
func check(ctx context.Context, req *action.Request) error {
	via, err := uniform.CheckVia(req, uniform.ViaWeb)
	if err != nil {
		return err
	}

	if via != uniform.ViaWeb {
		return uniform.NoCheck(req, via)
	}

	err = withAPI(ctx, req, func(*api) error { return nil })
	if err != nil {
		return err
	}

	req.Printf("%s (%s): web login as %s accepted", req.Name, req.Family, req.User())

	return nil
}

func uptime(ctx context.Context, req *action.Request) error {
	return withAPI(ctx, req, func(api *api) error {
		info, err := api.sysinfo(ctx)
		if err != nil {
			return err
		}

		root := info.Own.Root
		system := uniform.System{
			Name: cmp.Or(root["server_name"], info.Hostname), Model: info.model(), Serial: root["serial_number"],
			Firmware: info.firmware(), Uptime: "",
		}

		seconds, ok := uptimeSeconds(root)
		if ok {
			system.Uptime = uniform.Duration(seconds)
		}

		uniform.PrintSystem(req, system)

		return nil
	})
}

// uptimeSeconds adds up the uptime QTS splits into days, hours, minutes and seconds.
func uptimeSeconds(root fields) (int64, bool) {
	var total int64

	for _, part := range []struct {
		name    string
		seconds int64
	}{{"uptime_day", 86400}, {"uptime_hour", 3600}, {"uptime_min", 60}, {"uptime_sec", 1}} {
		value, err := strconv.ParseInt(root[part.name], 10, 64)
		if err != nil {
			return 0, false
		}

		total += value * part.seconds
	}

	return total, true
}

// ReadWeb reads the state of a QNAP NAS through the QTS web API: system information and health, volumes,
// the SMART summary of each disk and the firmware update QTS knows of.
func ReadWeb(ctx context.Context, req *action.Request) (*nas.State, error) {
	var state *nas.State

	err := withAPI(ctx, req, func(api *api) error {
		var err error

		state, err = api.read(ctx)

		return err
	})

	return state, err
}

func (a *api) read(ctx context.Context) (*nas.State, error) {
	info, err := a.sysinfo(ctx)
	if err != nil {
		return nil, err
	}

	health, err := a.get(ctx, manaReq, "subfunc", "sysinfo", "sysHealth", "1")
	if err != nil {
		return nil, err
	}

	volumes, err := a.get(ctx, chartReq, "chart_func", "disk_usage", "disk_select", "all", "include", "all")
	if err != nil {
		return nil, err
	}

	disks, err := a.get(ctx, qsmart, "func", "all_hd_data")
	if err != nil {
		return nil, err
	}

	state := &nas.State{
		Model: info.model(), Serial: info.Own.Root["serial_number"], Firmware: info.firmware(), System: nil,
		Volumes: nil, Disks: nil, Alarms: nil,
	}

	// The update check is a convenience: a NAS without Internet access answers it with an error.
	update, err := a.get(ctx, sysReq, "subfunc", "firm_update")
	if err == nil {
		state.Firmware = withUpdate(state.Firmware, info, update.Own.NewVersion)
	}

	readSystem(state, health.Own.Health, info.Own.Root)
	readWebVolumes(state, volumes)
	readWebDisks(state, disks)

	return state, nil
}

// withUpdate adds the newer firmware QTS offers, such as "5.0.1.2376 Build 20230421", to firmware.
func withUpdate(firmware string, info *answer, offered string) string {
	current := info.Firmware.Version + "." + info.Firmware.Number
	if offered == "" || firmware == "" || strings.HasPrefix(offered, current+" ") || offered == current {
		return firmware
	}

	return firmware + " (update available: " + offered + ")"
}

// readSystem writes the overall health, the temperatures and the system fans, raising what QTS flags.
func readSystem(state *nas.State, health string, root fields) {
	if health != "" {
		state.System = append(state.System, health)

		if !strings.EqualFold(health, healthGood) {
			state.Alarms = append(state.Alarms, "system "+health)
		}
	}

	for _, sensor := range []struct{ label, value, warning string }{
		{"CPU", root["cpu_tempc"], root["CPUTempWarnT"]},
		{"system", root["sys_tempc"], root["SysTempWarnT"]},
	} {
		if sensor.value == "" {
			continue
		}

		state.System = append(state.System, sensor.label+" "+sensor.value+" °C")

		if hot(sensor.value, sensor.warning) {
			state.Alarms = append(state.Alarms, sensor.label+" at "+sensor.value+" °C")
		}
	}

	count, err := strconv.Atoi(root["sysfan_count"])
	if err != nil {
		return
	}

	for fan := 1; fan <= count; fan++ {
		number := strconv.Itoa(fan)
		label := "fan " + number

		if root["sysfan_fail"+number] == failed {
			state.System = append(state.System, label+" failed")
			state.Alarms = append(state.Alarms, label+" failed")

			continue
		}

		if speed := root["sysfan"+number]; speed != "" {
			state.System = append(state.System, label+" "+speed+" RPM")
		}
	}
}

// hot reports a temperature at or above its warning threshold; either may be missing.
func hot(value, warning string) bool {
	reading, err := strconv.Atoi(value)
	if err != nil {
		return false
	}

	limit, err := strconv.Atoi(warning)

	return err == nil && limit > 0 && reading >= limit
}

// readWebVolumes writes each volume with its RAID type, state and space; QTS numbers the states, and only 0
// is known to mean ready.
func readWebVolumes(state *nas.State, volumes *answer) {
	for _, volume := range volumes.Volumes {
		name := cmp.Or(volume.Label, "volume "+volume.Value)
		status := "ready"

		if volume.Status != volumeOK {
			status = "state " + cmp.Or(volume.Status, missing)
			state.Alarms = append(state.Alarms, name+" in "+status)
		}

		parts := []string{status}
		if volume.Kind != "" {
			parts = []string{volume.Kind, status}
		}

		for _, use := range volumes.Uses {
			total, errTotal := strconv.ParseUint(use.Total, 10, 64)
			free, errFree := strconv.ParseUint(use.Free, 10, 64)

			if use.Value == volume.Value && errTotal == nil && errFree == nil {
				parts = append(parts, nas.Size(free)+" free of "+nas.Size(total))
			}
		}

		state.Volumes = append(state.Volumes, nas.Item{Name: name, State: strings.Join(parts, ", ")})
	}
}

// readWebDisks writes each bay that holds a disk, with the states of NAS-MIB, which qsmart.cgi shares.
func readWebDisks(state *nas.State, disks *answer) {
	for _, disk := range disks.Disks {
		if disk.Status == hdNoDisk {
			continue
		}

		name := "disk " + disk.Number
		model := strings.TrimSpace(disk.Model + " " + disk.Capacity)
		parts := []string{cmp.Or(model, missing), diskState(disk.Status)}

		if disk.Health != "" {
			parts = append(parts, "SMART "+disk.Health)
		}

		if disk.Temperature != "" {
			parts = append(parts, disk.Temperature+" °C")
		}

		state.Disks = append(state.Disks, nas.Item{Name: name, State: strings.Join(parts, ", ")})
		state.Alarms = append(state.Alarms, diskAlarms(name, disk.Status, disk.Health, disk.Temperature,
			disk.TempAlert, disks.DiskWarning)...)
	}
}

// diskAlarms raises a disk that is not ready, has bad SMART health or runs hot.
func diskAlarms(name, status, health, temperature, alert, warning string) []string {
	var alarms []string

	if status != hdReady {
		alarms = append(alarms, name+" "+diskState(status))
	}

	if health != "" && !strings.EqualFold(health, smartOK) {
		alarms = append(alarms, name+" SMART "+health)
	}

	if (alert != "" && alert != "0") || hot(temperature, warning) {
		alarms = append(alarms, name+" at "+cmp.Or(temperature, missing)+" °C")
	}

	return alarms
}

// webSpecs are the functions that log in to the web of a QNAP.
func webSpecs() []*action.Spec {
	families := []string{nas.QNAP}

	return []*action.Spec{
		uniform.CheckSpec(config.KindNAS, families, " NAS: the web, only for a QNAP whose entry has a password "+
			"of its own, through the QTS web API.", check),
		uniform.UptimeSpec(config.KindNAS, families, " QNAP: through the QTS web API, only for a NAS whose "+
			"entry has a password of its own.", uptime),
	}
}
