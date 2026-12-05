package camera

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/transport/web"
)

// reolinkAPI takes every command of the Reolink API as a JSON list, with the command and the session token
// in the URL too, as reolink_aio sends them.
const reolinkAPI = "/cgi-bin/api.cgi"

// reolinkLogin is the command that opens a session.
const reolinkLogin = "Login"

// reolink reads a Reolink camera or recorder through a token session: Login gives the token, Logout ends it,
// since the camera keeps only a few at once.
type reolink struct {
	req     *action.Request
	session *web.Session
	token   string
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
			Name, Model, FirmVer string
		}
	}

	err := r.with(ctx, func() error { return r.call(ctx, "GetDevInfo", map[string]any{}, &answer) })
	if err != nil {
		return uniform.System{}, err
	}

	info := answer.DevInfo

	return uniform.System{Name: info.Name, Model: info.Model, Firmware: info.FirmVer, Uptime: ""}, nil
}

// clock reads the wall clock of the camera, which GetTime gives in fields; its timeZone field is left out,
// so the time is compared as local time of this host, as the other cameras' are.
func (r *reolink) clock(ctx context.Context) (uniform.Answer, error) {
	var answer struct {
		Time struct {
			Year, Mon, Day, Hour, Min, Sec int
		}
	}

	err := r.with(ctx, func() error { return r.call(ctx, "GetTime", map[string]any{}, &answer) })
	if err != nil {
		return uniform.Answer{}, err
	}

	clock := answer.Time
	shown := fmt.Sprintf("%04d-%02d-%02d %02d:%02d:%02d", clock.Year, clock.Mon, clock.Day, clock.Hour, clock.Min,
		clock.Sec)

	value, valid := uniform.Date(clock.Year, clock.Mon, clock.Day, clock.Hour, clock.Min, clock.Sec,
		uniform.HostZone())
	if !valid {
		return uniform.Answer{}, fmt.Errorf("%w: GetTime gave %s", errUnexpected, shown)
	}

	return uniform.Answer{Time: value, Shown: "GetTime " + shown, Note: "", Zoned: false}, nil
}

// with logs in, runs work and logs out, also when work fails.
func (r *reolink) with(ctx context.Context, work func() error) error {
	err := r.login(ctx)
	if err != nil {
		return err
	}

	err = work()

	return errors.Join(err, r.logout(ctx))
}

// login opens the session over HTTPS only: Login carries the password in its body.
func (r *reolink) login(ctx context.Context) error {
	password, err := r.req.Password()
	if err != nil {
		return err
	}

	r.session = web.New(r.req.Address())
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

// logout ends the session; its answer is not JSON on every firmware, so only the request has to succeed.
func (r *reolink) logout(ctx context.Context) error {
	_, err := r.post(ctx, "Logout", map[string]any{})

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
		return fmt.Errorf("%w: %s answered %d: %.200s", errUnexpected, command, response.Status, response.Text())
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
