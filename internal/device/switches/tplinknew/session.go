// Package tplinknew manages the newer TP-Link switches (JetStream and Omada), whose web is a JSON
// application: forms answer 501 and every request carries the _tid_ and usrLvl of the login.
//
// Since firmware 3.20.26 the web of the SG3210 goes over HTTPS (over HTTP the login answers "sessions
// full"), which detection already chooses, and it locks the login after several failures. Over HTTPS these
// switches close without a TLS notice, so an answer is read even when the connection ends badly.
package tplinknew

import (
	"context"
	"crypto/rsa"
	"encoding/hex"
	"encoding/json"
	"encoding/json/jsontext"
	"fmt"
	"math/big"
	"net/http"
	"regexp"
	"strconv"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/device/switches"
	"github.com/inode64/netbrida/internal/secret"
	"github.com/inode64/netbrida/internal/transport/web"
)

// readModel reads a model of the web, such as sysReboot.json; stores, such as userManagement.json, read with
// load, and a model asked to load answers its defaults.
const readModel = `{"operation":"read"}`

const (
	// tidField and levelField carry the token and the user level of the login in every request.
	tidField    = "_tid_"
	levelField  = "usrLvl"
	jsonTrue    = "true"
	saveTimeout = 400 * time.Second
	briefLength = 160
)

// success is how the scripts judged an answer: a TLS close without notice can cut the end of the JSON.
var success = regexp.MustCompile(`"success": *true`)

// Family is the web login of the newer TP-Link switches.
func Family() *switches.Family {
	return &switches.Family{
		CheckConsole: func(ctx context.Context, req *action.Request) error { return NewCLI(req).check(ctx) },
		CloseStale:   nil, Login: login, Name: switches.TPLinkNew,
	}
}

// Session is a logged-in web session.
type Session struct {
	web   *web.Session
	tid   string
	level string
}

// SG2210MP 6.4.2 requires the encrypted password and the exact modulus the web received. Firmware without a login
// key takes the password as it is.
func loginBody(ctx context.Context, browser *web.Session, user, password string) ([]byte, error) {
	form := map[string]string{"username": user, "password": password, "operation": "write"}

	response, err := browser.PostJSON(ctx, "/data/rsakey.json", []byte(readModel))
	if err != nil {
		return nil, err
	}

	key, err := loginKey(response)
	if err != nil {
		return nil, err
	}

	if len(key) > 0 {
		form["nn"] = switches.JSONText(key["nn"])

		form["password"], err = encryptPassword(form["nn"], switches.JSONText(key["ee"]), password)
		if err != nil {
			return nil, err
		}
	}

	body, err := json.Marshal(form)
	if err != nil {
		return nil, fmt.Errorf("login request: %w", err)
	}

	return body, nil
}

// loginKey reads the login key, empty on firmware without one: it does not have the address, or answers a success
// without data, as a T2600G-28TS v4, a TL-SG3428 v2 and an SG3210 v3.20 do to any model they do not know. Any
// other answer is a broken key, which must stop the login before it sends the password.
func loginKey(response *web.Response) (map[string]json.RawMessage, error) {
	if response.Status == http.StatusNotFound || response.Status == http.StatusNotImplemented {
		return map[string]json.RawMessage{}, nil
	}

	var reply struct {
		Data    map[string]json.RawMessage `json:"data"`
		Success bool                       `json:"success"`
	}

	valid := response.Status == http.StatusOK && json.Unmarshal(response.Body, &reply) == nil && reply.Success
	if !valid || reply.Data != nil && switches.JSONText(reply.Data["encryptType"]) != "1" {
		return nil, fmt.Errorf("%w: invalid login key response (HTTP %d)", switches.ErrBlocked, response.Status)
	}

	return reply.Data, nil
}

func encryptPassword(modulus, exponent, password string) (string, error) {
	const maxHexLength = 8192 / 4
	if len(modulus) > maxHexLength {
		return "", fmt.Errorf("%w: oversized login key", switches.ErrBlocked)
	}

	raw, err := hex.DecodeString(modulus)
	if err != nil {
		return "", fmt.Errorf("%w: invalid login modulus", switches.ErrBlocked)
	}

	value, err := strconv.ParseUint(exponent, 16, 31)
	if err != nil {
		return "", fmt.Errorf("%w: invalid login exponent", switches.ErrBlocked)
	}

	key := &rsa.PublicKey{N: new(big.Int).SetBytes(raw), E: int(value)}

	encrypted, err := switches.EncryptLogin(key, password)
	if err != nil {
		return "", fmt.Errorf("%w: %w", switches.ErrBlocked, err)
	}

	return hex.EncodeToString(encrypted), nil
}

// login sends the credentials as JSON as the browser does. Only errorcode 1 is a wrong
// password; any other (full sessions, or since 3.20.26 the lockout after failures, with waitTime) must
// stop further attempts, which would cause or lengthen a lockout.
//
//nolint:ireturn // Family.Login hides each family behind switches.Session.
func login(ctx context.Context, browser *web.Session, user, password string) (switches.Session, error) {
	body, err := loginBody(ctx, browser, user, password)
	if err != nil {
		return nil, err
	}

	response, err := browser.PostJSON(ctx, "/data/login.json", body)
	if err != nil {
		return nil, err
	}

	var answer map[string]json.RawMessage

	err = json.Unmarshal(response.Body, &answer)
	if err != nil {
		return nil, fmt.Errorf("%w: the login answer is not JSON", switches.ErrBlocked)
	}

	// Without a data object carrying the token, the login did not succeed; the error code tells why.
	var data map[string]json.RawMessage

	_ = json.Unmarshal(answer["data"], &data) //nolint:errcheck // See above.

	if token := switches.JSONText(data[tidField]); answer["success"].Kind() == jsontext.KindTrue && token != "" {
		return &Session{web: browser, tid: token, level: switches.JSONText(data[levelField])}, nil
	}

	waitTime, waits := answer["waitTime"]
	if string(answer["errorcode"]) == "1" && !waits {
		return nil, switches.ErrLogin
	}

	reason := "errorcode " + switches.JSONText(answer["errorcode"])
	if waits {
		reason += ", wait " + switches.JSONText(waitTime) + " s"
	}

	return nil, fmt.Errorf("%w: the login does not fail on the password (%s)", switches.ErrBlocked, reason)
}

// Token is the _tid_ of the session.
func (s *Session) Token() string { return s.tid }

// Post sends body as the web does: JSON to path with the token of the session in the URL.
func (s *Session) Post(ctx context.Context, path string, body []byte, options ...web.Option) (*web.Response, error) {
	token := web.Query(web.Values(tidField, s.tid, levelField, s.level))

	return s.web.PostJSON(ctx, path, body, append([]web.Option{token}, options...)...)
}

// ChangePassword reads the users with load and sends the row of user with update. The switch returns the
// passwords as old_pwd and new_pwd and the web sends old_password and new_password, so both go.
func (s *Session) ChangePassword(ctx context.Context, masker *secret.Masker, user, current, next string) error {
	response, err := s.Post(ctx, "/data/userManagement.json", []byte(`{"operation":"load"}`))
	if err != nil {
		return err
	}

	var users struct {
		Data []map[string]json.RawMessage `json:"data"`
	}

	err = json.Unmarshal(response.Body, &users)
	if err != nil {
		return fmt.Errorf("%w: user list: %w", switches.ErrUnexpected, err)
	}

	row := findUser(users.Data, user)
	if row == nil {
		return fmt.Errorf("%w: user %s not found in the web", switches.ErrUnexpected, user)
	}

	for name, value := range map[string]string{
		"old_password": current, "new_password": next, "old_pwd": current, "new_pwd": next,
	} {
		encoded, marshalErr := json.Marshal(value)
		if marshalErr != nil {
			return fmt.Errorf("password change: %w", marshalErr)
		}

		row[name] = encoded
	}

	body, err := json.Marshal(map[string]any{"operation": "update", "new": []map[string]json.RawMessage{row}})
	if err != nil {
		return fmt.Errorf("password change: %w", err)
	}

	response, err = s.Post(ctx, "/data/userManagement.json", body)
	if err != nil {
		return err
	}

	if !success.Match(response.Body) {
		return fmt.Errorf("%w: the change answers %s", switches.ErrUnexpected,
			switches.Brief(masker.Mask(response.Text()), briefLength))
	}

	return nil
}

func findUser(rows []map[string]json.RawMessage, user string) map[string]json.RawMessage {
	for _, row := range rows {
		if switches.JSONText(row["user_name"]) == user {
			return row
		}
	}

	return nil
}

// Save does what the Save button does. configState, which the web uses to warn about unsaved changes, does
// not answer on these firmware.
func (s *Session) Save(ctx context.Context) error {
	response, err := s.Post(ctx, "/data/configsaveFile.json", []byte(`{}`), web.Timeout(saveTimeout))
	if err != nil {
		return err
	}

	if !success.Match(response.Body) {
		return fmt.Errorf("%w: saving answers %s", switches.ErrUnexpected,
			switches.Brief(response.Text(), briefLength))
	}

	return nil
}

// Logout ends the session.
func (s *Session) Logout(ctx context.Context) error {
	_, err := s.Post(ctx, "/data/logout.json", []byte(`{"operation":"write"}`))

	return err
}

// with opens a session, runs work and logs out.
func with(ctx context.Context, req *action.Request, work func(*Session) error) error {
	return switches.WithSession(ctx, req, Family(), work)
}
