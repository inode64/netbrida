// Package tplinklegacy manages the older TP-Link switches through their web, whose pages carry a _tid_ token.
//
// The session belongs to the source address, not to a cookie: while one is open, / serves the frameset
// instead of the login and the next login goes through LoginConfirm, so a stale session is closed first.
// Forms are sent with GET, as the pages do.
package tplinklegacy

import (
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/device/switches"
	"github.com/inode64/netbrida/internal/transport/web"
)

const (
	saveTimeout = 180 * time.Second
	// adminLevel is what the user form sends for Admin in the row format.
	adminLevel = "3"
	// tidField is the form field and the query parameter that carry the token of the session.
	tidField   = "_tid_"
	logoutPage = "/userRpm/Logout.htm"
)

var (
	tidValue  = regexp.MustCompile(`g_tid *= *'([0-9a-f]{8,})'`)
	userList  = regexp.MustCompile(`(?s)userManageList = new Array\((.*?)\);`)
	saveValue = regexp.MustCompile(`var result = (new Array\( *|\[ *)0[\] ,]`)
)

// Family is the web login of the older TP-Link switches.
func Family() *switches.Family {
	return &switches.Family{
		CheckConsole: nil,
		CloseStale:   closeStale,
		Login:        login,
		Name:         switches.TPLinkLegacy,
		EOL:          "\r\n",
	}
}

// Session is a logged-in web session, identified by its _tid_.
type Session struct {
	web *web.Session
	tid string
}

// tid reads the token of the session open from this address, from the frameset / serves once logged in;
// empty when there is none.
func tid(ctx context.Context, browser *web.Session) (string, error) {
	response, err := browser.Get(ctx, "/")
	if err != nil {
		return "", err
	}

	match := tidValue.FindStringSubmatch(response.Text())
	if match == nil {
		return "", nil
	}

	return match[1], nil
}

// closeStale logs out a session left open from this address: otherwise it stays until it expires and the
// next login would be taken as good without checking the password.
func closeStale(ctx context.Context, browser *web.Session) error {
	token, err := tid(ctx, browser)
	if err != nil || token == "" {
		return err
	}

	_, err = browser.Get(ctx, withToken(logoutPage, token))

	return err
}

// login posts the form and then looks at whether / serves the frameset with the token: the answer to the
// login itself changes with the firmware.
//
//nolint:ireturn // Family.Login hides each family behind switches.Session.
func login(ctx context.Context, browser *web.Session, user, password string) (switches.Session, error) {
	_, err := browser.Post(ctx, "/logon/LogonRpm.htm", web.Values("username", user, "password", password,
		"logon", "Login"))
	if err != nil {
		return nil, err
	}

	token, err := tid(ctx, browser)
	if err != nil {
		return nil, err
	}

	if token == "" {
		return nil, switches.ErrLogin
	}

	return &Session{web: browser, tid: token}, nil
}

// Token is the _tid_ of the session.
func (s *Session) Token() string { return s.tid }

// withToken is the address of a page with the token of a session, as every page of the web takes it.
func withToken(path, token string) string { return path + "?" + tidField + "=" + token }

// ChangePassword sends what the user form does: a GET with the old and new passwords, keeping the level
// and state of the user. Some firmware also need userstatus, without which they refuse the change, and
// pwdmode (1, Cipher, the web default). The answer, in var tip, does not tell success apart: logging in
// again does.
func (s *Session) ChangePassword(ctx context.Context, user, current, next string) error {
	page, err := s.Get(ctx, "/userRpm/UserManageRpm.htm", nil)
	if err != nil {
		return err
	}

	level, state, err := userLevel(page, user)
	if err != nil {
		return err
	}

	fields := web.Values("type", "modify", "username", user, "usertype", level)
	if strings.Contains(page, "&userstatus=") {
		fields.Add("userstatus", state)
	}

	if strings.Contains(page, "&pwdmode=") {
		fields.Add("pwdmode", "1")
	}

	fields = append(fields, web.Values("changepwd", "true", "pwd", next, "confirmpwd", next, "oldpwd", current,
		tidField, s.tid)...)

	response, err := s.web.Get(ctx, "/userRpm/UserManageRpm.htm", web.Query(fields))
	if err != nil {
		return err
	}

	if len(response.Body) == 0 {
		return fmt.Errorf("%w: empty answer to the change", switches.ErrUnexpected)
	}

	return nil
}

const briefLength = 160

// userLevel finds the level and state of user in userManageList. Most firmware list name, level and state
// flat, the level as a number (0 guest, 1 admin); the T2600G of 2017 uses rows [n, "name", "Admin", state],
// whose web sends level 1 when editing admin while the form value for Admin is 3.
func userLevel(page, user string) (string, string, error) {
	match := userList.FindStringSubmatch(page)
	if match == nil {
		return "", "", fmt.Errorf("%w: no userManageList in the user page", switches.ErrUnexpected)
	}

	body := match[1]
	if strings.Contains(body, "[") {
		return rowLevel(body, user)
	}

	values := strings.Split(body, ",")
	for index := range values {
		values[index] = strings.Trim(strings.TrimSpace(values[index]), `"`)
	}

	index := slices.Index(values, user)
	if index < 0 || index+2 >= len(values) || values[index+2] == "" {
		return "", "", fmt.Errorf("%w: user %s not found in the web", switches.ErrUnexpected, user)
	}

	return values[index+1], values[index+2], nil
}

func rowLevel(body, user string) (string, string, error) {
	var rows [][]json.RawMessage

	err := json.Unmarshal([]byte("["+body+"]"), &rows)
	if err != nil {
		return "", "", fmt.Errorf("%w: userManageList rows: %w", switches.ErrUnexpected, err)
	}

	for _, row := range rows {
		if len(row) < 4 || text(row[1]) != user {
			continue
		}

		if text(row[2]) != "Admin" {
			return "", "", fmt.Errorf("%w: user %s is not Admin", switches.ErrUnexpected, user)
		}

		return adminLevel, text(row[3]), nil
	}

	return "", "", fmt.Errorf("%w: user %s not found in the web", switches.ErrUnexpected, user)
}

// text returns a JSON string or number as the switch expects it back in a form.
func text(raw json.RawMessage) string {
	var value string
	if json.Unmarshal(raw, &value) == nil {
		return value
	}

	var number json.Number
	if json.Unmarshal(raw, &number) == nil {
		return number.String()
	}

	return strings.TrimSpace(string(raw))
}

// Save does what Save Config does; it may take a while. The page says it saved when result[0] is 0
// (new Array(0, …) or, on the T2600G, [0]).
func (s *Session) Save(ctx context.Context) error {
	response, err := s.web.Get(ctx, withToken("/userRpm/ConfigsaveFileRpm.htm", s.tid), web.Timeout(saveTimeout))
	if err != nil {
		return err
	}

	if !saveValue.MatchString(switches.OneLine(response.Text())) {
		return fmt.Errorf("%w: saving answers %s", switches.ErrUnexpected, switches.Brief(response.Text(), briefLength))
	}

	return nil
}

// Logout ends the session; otherwise it stays open for this address until it expires.
func (s *Session) Logout(ctx context.Context) error {
	_, err := s.web.Get(ctx, withToken(logoutPage, s.tid))

	return err
}

// Get loads a page of the session with fields as its form sends them: _tid_ first, as the pages do, then
// fields. It returns the page without line breaks, which the scripts the pages embed do not need.
func (s *Session) Get(ctx context.Context, path string, fields web.Form) (string, error) {
	response, err := s.web.Get(ctx, path, web.Query(append(web.Values(tidField, s.tid), fields...)))
	if err != nil {
		return "", err
	}

	return switches.OneLine(response.Text()), nil
}

// with opens a session, runs work and logs out.
func with(ctx context.Context, req *action.Request, work func(*Session) error) error {
	return switches.WithSession(ctx, req, Family(), work)
}

// quotedValues returns the strings of the first match of pattern in page.
func quotedValues(pattern *regexp.Regexp, page string) []string {
	matches := quoted.FindAllStringSubmatch(pattern.FindString(page), -1)
	values := make([]string, 0, len(matches))

	for _, match := range matches {
		values = append(values, match[1])
	}

	return values
}

var quoted = regexp.MustCompile(`"([^"]*)"`)
