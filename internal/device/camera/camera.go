// Package camera describes the camera device type: IP cameras and recorders of Dahua, Hikvision and Reolink,
// read through the HTTP API of each maker with the credentials of the device.
//
// Cameras lock an account or an address after a few refused logins, so every function stops at the first refusal.
package camera

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/transport/web"
)

// Camera families.
const (
	Dahua     = "dahua"
	Hikvision = "hikvision"
	Reolink   = "reolink"
)

var (
	// ErrFamily reports a camera whose configuration does not say who made it.
	ErrFamily = errors.New("a camera needs its family in the configuration")
	// errLogin reports credentials the camera refused.
	errLogin = errors.New("login refused")
	// errBlocked reports a camera that refuses logins for a while after too many refused ones.
	errBlocked = errors.New("login blocked")
	// errUnexpected reports an answer this package does not understand.
	errUnexpected = errors.New("unexpected answer from the camera")
)

func families() []string { return []string{Dahua, Hikvision, Reolink} }

// Kind describes the camera type for the catalog.
func Kind() action.Kind {
	return action.Kind{Resolve: resolve, Kind: config.KindCamera, Families: families()}
}

// resolve refuses to guess: the web root of a camera changes more with its firmware than with its maker, and
// a wrong guess would spend a login attempt.
func resolve(context.Context, *config.Config, string, *config.Device) (string, error) {
	return "", fmt.Errorf("%w: %s", ErrFamily, strings.Join(families(), ", "))
}

// api is how the functions read the API of one family.
type api interface {
	// check logs in and out, read only.
	check(ctx context.Context) error
	// system reads the name, model, firmware and uptime the camera reports.
	system(ctx context.Context) (uniform.System, error)
	// clock reads the date and time of the camera.
	clock(ctx context.Context) (uniform.Answer, error)
}

// timeSetter is the API of a family whose time netbrida sets: Dahua and Reolink. Hikvision has none: no camera
// of it has been at hand to try the ISAPI writes on.
type timeSetter interface {
	// setTime points the NTP of the camera at server, sets Central European time with summer time and sets the
	// clock to this host's, showing the settings before and after. It returns the time sent.
	setTime(ctx context.Context, server string) (time.Time, error)
}

// ruleReader is the API of a family whose time zone and summer time netbrida compares with those setTime sets:
// Dahua and Reolink.
type ruleReader interface {
	// rule compares the time zone and summer time of the camera with those setTime sets.
	rule(ctx context.Context) (uniform.Rule, error)
}

const ntpPort = 123

// summerEdge is a change of summer time: the last Sunday of month, at hour. Central European summer time, as
// the switches take it, starts at 02:00 of the last Sunday of March and ends at 03:00 of the last Sunday of
// October.
type summerEdge struct {
	month, hour int
}

// summerEdges are the start and the end of summer time, in that order.
func summerEdges() [2]summerEdge {
	const startHour, endHour = 2, 3

	return [2]summerEdge{{month: int(time.March), hour: startHour}, {month: int(time.October), hour: endHour}}
}

// Specs lists the camera functions.
func Specs() []*action.Spec {
	return []*action.Spec{
		uniform.CheckSpec(config.KindCamera, families(), " Cameras: the web (default), through the HTTP API of "+
			"the maker; a single attempt, since cameras lock the account or the address after a few refused "+
			"logins.", with(check)),
		uniform.UptimeSpec(config.KindCamera, families(), " Cameras show only their name, model, serial number "+
			"and firmware: netbrida reads no uptime from their HTTP API.", with(uptime)),
		uniform.ClockSpec(config.KindCamera, families(), " Dahua (global.cgi getCurrentTime) and Reolink "+
			"(GetTime) give no UTC offset; Hikvision reads /ISAPI/System/time. The rule compares, on Dahua, "+
			"NTP.TimeZone and the Locales table and, on Reolink, the timeZone and Dst of GetTime.", with(clock)),
		{
			Run: with(setClock), Kind: config.KindCamera, Name: "time", Families: []string{Dahua, Reolink},
			Change: nil, Params: nil, Level: config.LevelWrite,
			Summary: "Take the time by NTP from the address the camera reaches this host by, in " +
				uniform.CentralEuropean + ", and set the clock to this host's local time at once, since the " +
				"camera asks NTP only every few minutes or once a day. Verify NTP, the clock and the rule. " +
				"Dahua by configManager.cgi and global.cgi setCurrentTime, Reolink by SetNtp and SetTime.",
		},
	}
}

// with runs run with the API of the family of the device.
func with(run func(ctx context.Context, req *action.Request, camera api) error) uniform.Run {
	return func(ctx context.Context, req *action.Request) error {
		switch req.Family {
		case Dahua:
			return run(ctx, req, &dahua{req: req})
		case Hikvision:
			return run(ctx, req, &hikvision{req: req})
		case Reolink:
			return run(ctx, req, &reolink{req: req, session: nil, dst: nil, token: "", zone: 0})
		default:
			return fmt.Errorf("%w: not %q", ErrFamily, req.Family)
		}
	}
}

func check(ctx context.Context, req *action.Request, camera api) error {
	return uniform.CheckLogin(ctx, req, uniform.ViaWeb, camera.check)
}

func uptime(ctx context.Context, req *action.Request, camera api) error {
	system, err := camera.system(ctx)
	if err != nil {
		return err
	}

	uniform.PrintSystem(req, system)

	return nil
}

func clock(ctx context.Context, req *action.Request, camera api) error {
	_, err := readClock(ctx, req, camera)

	return err
}

// readClock reads the clock of the camera and its rule, and shows them.
func readClock(ctx context.Context, req *action.Request, camera api) (*uniform.Reading, error) {
	reading, err := uniform.ReadClock(ctx, camera.clock)
	if err != nil {
		return nil, err
	}

	if reader, ok := camera.(ruleReader); ok {
		uniform.ReadRule(ctx, &reading, reader.rule)
	}

	uniform.PrintClock(req, &reading)

	return &reading, nil
}

// setMargin is how far from this host's the clock of a camera may be just after time sets it: the setting takes as
// long as its requests.
const setMargin = 10 * time.Second

// setClock sets the time of a camera whose family can, then reads its clock back: a camera may answer OK and keep the
// one it had.
func setClock(ctx context.Context, req *action.Request, camera api) error {
	setter, ok := camera.(timeSetter)
	if !ok {
		return fmt.Errorf("%w: time on %s cameras", action.ErrUnsupported, req.Family)
	}

	server, err := req.Server(ctx)
	if err != nil {
		return err
	}

	sent, err := setter.setTime(ctx, server)
	if err != nil {
		return err
	}

	reading, err := readClock(ctx, req, camera)
	if err != nil {
		return err
	}

	if reading.Rule != nil && reading.Rule.Err != nil {
		return fmt.Errorf("%w: %s: cannot verify time zone and summer time: %w", errUnexpected, req.Name,
			reading.Rule.Err)
	}

	if reading.Drift().Abs() > setMargin || reading.Rule != nil && len(reading.Rule.Differs) > 0 {
		return fmt.Errorf("%w: %s took the time and kept its clock, or its time zone and summer time", errUnexpected,
			req.Name)
	}

	req.Printf("%s: NTP from %s, UTC+01:00 with summer time, clock set to %s", req.Name, server,
		sent.Format(time.DateTime))

	return nil
}

// hostNow is this host's time in its zone, the one the camera clocks are compared in.
func hostNow() time.Time { return time.Now().In(uniform.HostZone()) }

// digestClock reads the clock of the camera out of what it answers at path, wherever that gives the date and
// time.
func digestClock(ctx context.Context, req *action.Request, path string) (uniform.Answer, error) {
	text, err := digestGet(ctx, req, path)
	if err != nil {
		return uniform.Answer{}, err
	}

	return uniform.FindClock(text, time.Now())
}

// digestGet asks the camera for path, answering its Digest challenge with the credentials of the device, and
// returns the body of a 200 answer.
func digestGet(ctx context.Context, req *action.Request, path string) (string, error) {
	password, err := req.Password()
	if err != nil {
		return "", err
	}

	session, err := web.NewWithTLS(req.Address(), req.Device.TLS.CAFile, req.Device.TLS.SkipVerify)
	if err != nil {
		return "", err
	}

	response, err := session.Get(ctx, path, web.Digest(req.User(), password))
	// Some recorders answer only over HTTPS. A refused connection reached nothing, nor did HTTP at the port of an
	// HTTPS web, so trying HTTPS costs no login attempt.
	if refused(err) || session.WantsHTTPS(response, err) {
		response, err = session.GetOverHTTPS(ctx, path, err, web.Digest(req.User(), password))
	}

	if err != nil {
		return "", err
	}

	switch response.Status {
	case http.StatusOK:
		return response.Text(), nil
	case http.StatusUnauthorized:
		return "", fmt.Errorf("%w: %s (%s) refused %s and its password", errLogin, req.Name, req.Family, req.User())
	default:
		return "", fmt.Errorf("%w: %s (%s) answered %d to %s", errUnexpected, req.Name, req.Family, response.Status,
			path)
	}
}

// refused reports a connection the device refused, before any request reached it.
func refused(err error) bool {
	var dial *net.OpError

	return errors.As(err, &dial) && dial.Op == "dial"
}
