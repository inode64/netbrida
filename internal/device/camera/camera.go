// Package camera describes the camera device type: IP cameras and recorders of Dahua, Hikvision and Reolink,
// read through the HTTP API of each maker with the credentials of the device.
//
// Cameras lock an account or an address after a few refused logins, so every function logs in once and
// stops at the first refusal.
package camera

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"strings"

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

// Specs lists the camera functions.
func Specs() []*action.Spec {
	return []*action.Spec{
		uniform.CheckSpec(config.KindCamera, families(), " Cameras: the web (default), through the HTTP API of "+
			"the maker; a single attempt, since cameras lock the account or the address after a few refused "+
			"logins.", with(check)),
		uniform.UptimeSpec(config.KindCamera, families(), " Cameras show only their name, model and firmware: "+
			"netbrida reads no uptime from their HTTP API.", with(uptime)),
		uniform.ClockSpec(config.KindCamera, families(), " Dahua (global.cgi getCurrentTime) and Reolink "+
			"(GetTime) give no UTC offset; Hikvision reads /ISAPI/System/time.", with(clock)),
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
			return run(ctx, req, &reolink{req: req, session: nil, token: ""})
		default:
			return fmt.Errorf("%w: not %q", ErrFamily, req.Family)
		}
	}
}

func check(ctx context.Context, req *action.Request, camera api) error {
	via, err := uniform.CheckVia(req, uniform.ViaWeb)
	if err != nil {
		return err
	}

	if via != uniform.ViaWeb {
		return uniform.NoCheck(req, via)
	}

	err = camera.check(ctx)
	if err != nil {
		return err
	}

	req.Printf("%s (%s): web login as %s accepted", req.Name, req.Family, req.User())

	return nil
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
	reading, err := uniform.ReadClock(ctx, camera.clock)
	if err != nil {
		return err
	}

	uniform.PrintClock(req, &reading)

	return nil
}

// digestGet asks the camera for path, answering its Digest challenge with the credentials of the device, and
// returns the body of a 200 answer.
func digestGet(ctx context.Context, req *action.Request, path string) (string, error) {
	password, err := req.Password()
	if err != nil {
		return "", err
	}

	session := web.New(req.Address())

	response, err := session.Get(ctx, path, web.Digest(req.User(), password))
	// Some recorders answer only over HTTPS. A refused connection reached nothing, so trying HTTPS costs no
	// login attempt.
	if refused(err) {
		session.UseHTTPS()

		response, err = session.Get(ctx, path, web.Digest(req.User(), password))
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
