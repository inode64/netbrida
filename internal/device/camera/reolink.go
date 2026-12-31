package camera

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/transport/web"
)

// reolinkAPI takes every command of the Reolink API as a JSON list, with the command and the session token
// in the URL too, as reolink_aio sends them.
const reolinkAPI = "/cgi-bin/api.cgi"

// reolinkLogin is the command that opens a session.
const reolinkLogin = "Login"

// Central European time as SetTime takes it: timeZone in seconds west of UTC, as a camera on UTC+01:00 gives
// -3600 in GetTime; the summer time offset in hours, week 5 the last of the month and weekday 0 Sunday, as
// reolink_aio reads them.
const (
	reolinkZone     = -3600
	reolinkLastWeek = 5
	reolinkSunday   = 0
	reolinkOn       = 1
	// reolinkZoneKey is the key of the time zone in the Time of GetTime and SetTime.
	reolinkZoneKey = "timeZone"
)

// reolink reads a Reolink camera or recorder through a token session: Login gives the token, Logout ends it,
// since the camera keeps only a few at once.
type reolink struct {
	req     *action.Request
	session *web.Session
	// dst and zone are the Dst and timeZone of the GetTime the clock read, which rule compares without another
	// login; dst is nil until the clock is read.
	dst   map[string]any
	token string
	zone  int
}

// reolinkAnswer is the answer to one command; encoding/json matches its fields to the camera's keys
// regardless of case, as for the other answers of this file.
type reolinkAnswer struct {
	Value json.RawMessage
	Error struct {
		Detail  string
		RspCode int
	}
	Code int
}

// reolinkError is a command the camera answered with an error code.
type reolinkError struct {
	command, detail string
	code            int
}

func (e *reolinkError) Error() string {
	return fmt.Sprintf("%s: %s (rspCode %d)", e.command, e.detail, e.code)
}

func (r *reolink) check(ctx context.Context) error {
	return r.with(ctx, func() error { return nil })
}

func (r *reolink) system(ctx context.Context) (uniform.System, error) {
	var answer struct {
		DevInfo struct {
			Name, Model, Serial, FirmVer string
		}
	}

	err := r.with(ctx, func() error { return r.call(ctx, "GetDevInfo", map[string]any{}, &answer) })
	if err != nil {
		return uniform.System{}, err
	}

	info := answer.DevInfo

	return uniform.System{
		Name: info.Name, Model: info.Model, Serial: info.Serial, Firmware: info.FirmVer, Uptime: "",
	}, nil
}

// clock reads the wall clock of the camera, which GetTime gives in fields; its timeZone field is left out,
// so the time is compared as local time of this host, as the other cameras' are.
func (r *reolink) clock(ctx context.Context) (uniform.Answer, error) {
	var answer struct {
		Dst  map[string]any
		Time struct {
			Year, Mon, Day, Hour, Min, Sec, TimeZone int
		}
	}

	err := r.with(ctx, func() error { return r.call(ctx, "GetTime", map[string]any{}, &answer) })
	if err != nil {
		return uniform.Answer{}, err
	}

	r.dst, r.zone = answer.Dst, answer.Time.TimeZone

	clock := answer.Time
	shown := fmt.Sprintf("%04d-%02d-%02d %02d:%02d:%02d", clock.Year, clock.Mon, clock.Day, clock.Hour, clock.Min,
		clock.Sec)

	value, valid := uniform.Date(clock.Year, clock.Mon, clock.Day, clock.Hour, clock.Min, clock.Sec,
		uniform.Unzoned())
	if !valid {
		return uniform.Answer{}, fmt.Errorf("%w: GetTime gave %s", errUnexpected, shown)
	}

	return uniform.Answer{Time: value, Shown: "GetTime " + shown, Note: "", Zoned: false}, nil
}

// with logs in, runs work and logs out, also when work fails. A logout that fails is told and no more: what work
// read is what matters, and the token expires.
func (r *reolink) with(ctx context.Context, work func() error) error {
	err := r.login(ctx)
	if err != nil {
		return err
	}

	err = action.Logout(ctx, work(), r.logout)
	if errors.Is(err, action.ErrLogout) {
		r.req.Printf("%s: %v", r.req.Name, err)

		return nil
	}

	return err
}

// login opens the session over HTTPS only: Login carries the password in its body.
func (r *reolink) login(ctx context.Context) error {
	password, err := r.req.Password()
	if err != nil {
		return err
	}

	r.session, err = web.NewWithTLS(r.req.Address(), r.req.Device.TLS.CAFile, r.req.Device.TLS.SkipVerify)
	if err != nil {
		return err
	}

	r.session.UseHTTPS()

	var answer struct {
		Token struct {
			Name string
		}
	}

	err = r.call(ctx, reolinkLogin, map[string]any{"User": map[string]string{
		"userName": r.req.User(), "password": password,
	}}, &answer)

	var refusal *reolinkError

	switch {
	// reolink_aio tells a lockout from a refused password only by the words of the detail.
	case errors.As(err, &refusal) && strings.Contains(strings.ToLower(refusal.detail), "locked"):
		return fmt.Errorf("%w: %s (%s): %w", errBlocked, r.req.Name, r.req.Family, err)
	case errors.As(err, &refusal):
		return fmt.Errorf("%w: %s (%s) as %s: %w", errLogin, r.req.Name, r.req.Family, r.req.User(), err)
	case err != nil:
		return err
	case answer.Token.Name == "":
		return fmt.Errorf("%w: Login gave no token", errUnexpected)
	}

	r.token = answer.Token.Name
	r.req.Masker.Add(r.token, "<TOKEN>")

	return nil
}

// logout ends the session; its answer is not JSON on every firmware, so only the request has to succeed. The
// token ends with it, so a later login asks without it, as reolink_aio does.
func (r *reolink) logout(ctx context.Context) error {
	_, err := r.post(ctx, "Logout", map[string]any{})
	r.token = ""

	return err
}

// call sends command with param and decodes the value of a successful answer into value.
func (r *reolink) call(ctx context.Context, command string, param, value any) error {
	response, err := r.post(ctx, command, param)
	if err != nil {
		return err
	}

	var answers []reolinkAnswer

	err = decode(response.Body, &answers)
	if err != nil || len(answers) != 1 || response.Status != http.StatusOK {
		// Masked before the cut: a camera may quote the login it does not read, and part of a password is no
		// longer hidden.
		return fmt.Errorf("%w: %s answered %d: %.200s", errUnexpected, command, response.Status,
			r.req.Masker.Mask(response.Text()))
	}

	if answers[0].Code != 0 {
		return &reolinkError{command: command, detail: answers[0].Error.Detail, code: answers[0].Error.RspCode}
	}

	err = decode(answers[0].Value, value)
	if err != nil {
		return fmt.Errorf("%w: %s: %w", errUnexpected, command, err)
	}

	return nil
}

// decode reads JSON into target, matching the keys of the camera to its fields regardless of case.
func decode(data []byte, target any) error {
	err := json.Unmarshal(data, target)
	if err != nil {
		return fmt.Errorf("decode: %w", err)
	}

	return nil
}

func (r *reolink) post(ctx context.Context, command string, param any) (*web.Response, error) {
	body, err := json.Marshal([]map[string]any{{"cmd": command, "action": 0, "param": param}})
	if err != nil {
		return nil, fmt.Errorf("%s: %w", command, err)
	}

	query := web.Values("cmd", command)
	if r.token != "" {
		query.Add("token", r.token)
	}

	return r.session.PostJSON(ctx, reolinkAPI, body, web.Query(query))
}

// reolinkTime holds GetNtp and GetTime as the camera gives them, so the settings it sends back keep the keys
// netbrida does not change, as reolink_aio does.
type reolinkTime struct {
	Ntp  map[string]any
	Dst  map[string]any
	Time map[string]any
}

// setTime takes the time by NTP from server in Central European time and sets the clock to this host's, in one
// session.
func (r *reolink) setTime(ctx context.Context, server string) (time.Time, error) {
	var now time.Time

	err := r.with(ctx, func() error {
		settings, err := r.showTime(ctx, "before")
		if err != nil {
			return err
		}

		ntp := map[string]any{"enable": reolinkOn, "server": server, "port": ntpPort}
		maps.Copy(settings.Ntp, ntp)

		var done struct{ RspCode int }

		err = r.call(ctx, "SetNtp", map[string]any{"Ntp": settings.Ntp}, &done)
		if err != nil {
			return err
		}

		maps.Copy(settings.Dst, reolinkSummerTime())

		now = hostNow()
		maps.Copy(settings.Time, map[string]any{
			"year": now.Year(), "mon": int(now.Month()), "day": now.Day(), "hour": now.Hour(), "min": now.Minute(),
			"sec": now.Second(), reolinkZoneKey: reolinkZone,
		})

		err = r.call(ctx, "SetTime", map[string]any{"Dst": settings.Dst, "Time": settings.Time}, &done)
		if err != nil {
			return err
		}

		have, err := r.showTime(ctx, "after")
		if err != nil {
			return err
		}

		for _, key := range slices.Sorted(maps.Keys(ntp)) {
			if fmt.Sprint(have.Ntp[key]) != fmt.Sprint(ntp[key]) {
				return fmt.Errorf("%w: %s: NTP %s was not applied", errUnexpected, r.req.Name, key)
			}
		}

		return nil
	})

	return now, err
}

// rule compares the timeZone and Dst of the GetTime the clock read with those setTime sends.
func (r *reolink) rule(context.Context) (uniform.Rule, error) {
	if r.dst == nil {
		return uniform.Rule{}, fmt.Errorf("%w: GetTime gave no Dst", errUnexpected)
	}

	// JSON numbers come as float64, which print as the integers setTime sends.
	have := map[string]string{reolinkZoneKey: strconv.Itoa(r.zone)}
	for key, value := range r.dst {
		have["Dst."+key] = fmt.Sprint(value)
	}

	want := web.Values(reolinkZoneKey, strconv.Itoa(reolinkZone))
	summer := reolinkSummerTime()

	for _, key := range slices.Sorted(maps.Keys(summer)) {
		want.Add("Dst."+key, fmt.Sprint(summer[key]))
	}

	return uniform.CompareRule(want, have), nil
}

// reolinkSummerTime is the Dst of Central European summer time, one hour ahead.
func reolinkSummerTime() map[string]any {
	dst := map[string]any{"enable": reolinkOn, "offset": 1}

	for index, edge := range summerEdges() {
		prefix := [2]string{"start", "end"}[index]
		maps.Copy(dst, map[string]any{
			prefix + "Mon": edge.month, prefix + "Week": reolinkLastWeek, prefix + "Weekday": reolinkSunday,
			prefix + "Hour": edge.hour, prefix + "Min": 0, prefix + "Sec": 0,
		})
	}

	return dst
}

// showTime reads and prints the NTP, the time zone and the summer time of the camera.
func (r *reolink) showTime(ctx context.Context, when string) (reolinkTime, error) {
	var settings reolinkTime

	err := r.call(ctx, "GetNtp", map[string]any{}, &settings)
	if err == nil {
		err = r.call(ctx, "GetTime", map[string]any{}, &settings)
	}

	if err != nil {
		return reolinkTime{}, err
	}

	// SetNtp and SetTime replace whole objects, including fields only the camera knows.
	if len(settings.Ntp) == 0 || len(settings.Time) == 0 || len(settings.Dst) == 0 {
		return reolinkTime{}, fmt.Errorf("%w: need Ntp, Time and Dst from GetNtp and GetTime", errUnexpected)
	}

	ntp, ntpErr := json.Marshal(settings.Ntp)
	dst, dstErr := json.Marshal(settings.Dst)

	err = errors.Join(ntpErr, dstErr)
	if err != nil {
		return reolinkTime{}, fmt.Errorf("time settings: %w", err)
	}

	r.req.Printf("%s: %s: Ntp %s timeZone %v Dst %s", r.req.Name, when, ntp, settings.Time[reolinkZoneKey], dst)

	return settings, nil
}
