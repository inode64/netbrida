// Package dgs2000 manages D-Link DGS-2000 switches through the RPC and forms of their web, as a browser does,
// and the time, the SNMP agent and port descriptions partly through their telnet console, whose reads are
// left to the web because paging can only be turned off there by changing the configuration.
package dgs2000

import (
	"context"
	"encoding/json"
	"encoding/json/jsontext"
	jsonv2 "encoding/json/v2"
	"fmt"
	"regexp"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/device/switches"
	"github.com/inode64/netbrida/internal/secret"
	"github.com/inode64/netbrida/internal/sleep"
	"github.com/inode64/netbrida/internal/transport/web"
)

const (
	briefLength = 100
	// saveChecks bounds the wait for the configuration copy, checked once a second as the web does.
	saveChecks = 90
	savePoll   = time.Second
	// funcName names the web form a BatchPost entry stands for.
	funcName = "FuncName"
	// authorization is the header that carries the token of the session after bearer; the login sends null.
	authorization = "Authorization"
	bearer        = "Bearer "
)

var (
	loginCode   = regexp.MustCompile(`'code': *0[,}]`)
	loginGambit = regexp.MustCompile(`'gambit': *'([^']*)'`)
	rpcCode     = regexp.MustCompile(`"code": *0[,}]`)
	saveDone    = regexp.MustCompile(`"tftpCfgTargetTftpOperationStatus": *"1"`)
	rpcError    = regexp.MustCompile(`"error":\{[^}]*\}`)
)

// Family is the web login of the DGS-2000.
func Family() *switches.Family {
	return &switches.Family{CheckConsole: nil, CloseStale: nil, Login: login, Name: switches.DGS2000}
}

// Session is a logged-in web session; its gambit goes as a Bearer token in every request.
type Session struct {
	web    *web.Session
	gambit string
}

// login sends the user and password encrypted with the key of web_pub_key_data.js in the URL of
// web_login_data.js, as the web does. It answers Ret={…'error':{…'code':N}, 'gambit':'…'}.
//
//nolint:ireturn // Family.Login hides each family behind switches.Session.
func login(ctx context.Context, browser *web.Session, user, password string) (switches.Session, error) {
	key, err := browser.Get(ctx, "/iss/specific/web_pub_key_data.js")
	if err != nil {
		return nil, err
	}

	encryptedUser, err := switches.JSEncrypt(key.Body, user)
	if err != nil {
		return nil, err
	}

	encryptedPassword, err := switches.JSEncrypt(key.Body, password)
	if err != nil {
		return nil, err
	}

	response, err := browser.Get(ctx, "/iss/specific/web_login_data.js",
		web.Query(web.Values("pelican", encryptedUser, "pinkpanther", encryptedPassword)),
		web.Header(authorization, bearer+"null"))
	if err != nil {
		return nil, err
	}

	// The switch refuses a password with a code in an answer that is right: an error is the web failing.
	if !response.Success() {
		return nil, fmt.Errorf("%w: the login answered HTTP %d", switches.ErrUnexpected, response.Status)
	}

	gambit := loginGambit.FindStringSubmatch(response.Text())
	if !loginCode.MatchString(response.Text()) || len(gambit) < 2 || gambit[1] == "" {
		return nil, switches.ErrLogin
	}

	return &Session{web: browser, gambit: gambit[1]}, nil
}

// Token is the gambit of the session.
func (s *Session) Token() string { return s.gambit }

// ChangePassword is the Edit of the User Accounts row, with the old and new password; the switch does not
// check the old one. userEncrypt 1 is "(Default)" and must be a number: as text the switch answers "SNMP
// Error Wrong Value".
func (s *Session) ChangePassword(ctx context.Context, masker *secret.Masker, user, current, next string) error {
	answer, err := s.Post(ctx, []any{map[string]any{
		"userName": user, "userEncrypt": 1, "userPassword": next, "userOldPassword": current,
		funcName: "webuseraccountmodify",
	}})
	if err != nil {
		return err
	}

	if !rpcCode.MatchString(answer) {
		return fmt.Errorf("%w: %s", switches.ErrUnexpected, outcome(masker.Mask(answer)))
	}

	return nil
}

// Save is Save Configuration into the configuration the switch boots next (cfgNextBootConfigId); as the web,
// it waits until tftpCfgTargetTftpOperationStatus turns 1.
func (s *Session) Save(ctx context.Context) error {
	global, err := s.Read(ctx, "sysCfgGlobal")
	if err != nil {
		return err
	}

	configID, err := nextBootConfig(global)
	if err != nil {
		return err
	}

	answer, err := s.Post(ctx, []any{map[string]any{
		"cfgOperConfigId": configID, "cfgSave": 1, funcName: "cfgInfoConfig",
	}})
	if err != nil {
		return err
	}

	if !rpcCode.MatchString(answer) {
		return fmt.Errorf("%w: saving answers %s", switches.ErrUnexpected, switches.Brief(answer, briefLength))
	}

	for range saveChecks {
		err = sleep.For(ctx, savePoll)
		if err != nil {
			return err
		}

		status, readErr := s.Read(ctx, "sysTftpCfgTargetGroup")
		if readErr != nil {
			return readErr
		}

		if saveDone.MatchString(status) {
			return nil
		}
	}

	return fmt.Errorf("%w: the switch does not confirm it saved configuration %s", switches.ErrUnexpected,
		configID)
}

// Logout ends the session.
func (s *Session) Logout(ctx context.Context) error {
	_, err := s.web.Get(ctx, "/wmi/logout?Gambit="+s.gambit, s.authorized())

	return err
}

type rpcCall struct {
	Params any    `json:"params"`
	Method string `json:"method"`
	ID     int    `json:"id"`
}

// Read is what RpcGet does in the web: CommonGet of a template.
func (s *Session) Read(ctx context.Context, template string) (string, error) {
	return s.rpc(ctx, rpcCall{Params: map[string]string{"Template": template}, Method: "CommonGet", ID: 0})
}

// Post is a BatchPost of the web forms in params.
func (s *Session) Post(ctx context.Context, params []any) (string, error) {
	return s.rpc(ctx, rpcCall{Params: params, Method: "BatchPost", ID: 0})
}

// rpc posts RPC=<JSON> to rpc.js with the gambit as Bearer token, as the web does.
func (s *Session) rpc(ctx context.Context, call rpcCall, options ...web.Option) (string, error) {
	// As the web sends them: a password with < or & must not arrive as \u003c, which the switch may not decode.
	body, err := jsonv2.Marshal(call, json.DefaultOptionsV1(), jsontext.EscapeForHTML(false))
	if err != nil {
		return "", fmt.Errorf("encode rpc: %w", err)
	}

	response, err := s.web.Post(ctx, "/iss/specific/rpc.js", web.Values("RPC", string(body)),
		append(options, s.authorized())...)
	if err != nil {
		return "", err
	}

	if !response.Success() {
		return "", fmt.Errorf("%w: rpc.js answers HTTP %d", switches.ErrUnexpected, response.Status)
	}

	return response.Text(), nil
}

// nextBootConfig reads cfgNextBootConfigId from the sysCfgGlobal answer, a number or a string; the save
// form sends it back as a string.
func nextBootConfig(answer string) (string, error) {
	return globalValue(answer, "cfgNextBootConfigId")
}

// outcome is the error object of an RPC answer, or its start.
func outcome(answer string) string {
	if found := rpcError.FindString(answer); found != "" {
		return found
	}

	return switches.Brief(answer, briefLength)
}

// with opens a session, runs work and logs out.
func with(ctx context.Context, req *action.Request, work func(*Session) error) error {
	return switches.WithSession(ctx, req, Family(), work)
}

// authorized carries the token of the session, as every request after the login does.
func (s *Session) authorized() web.Option { return web.Header(authorization, bearer+s.gambit) }
