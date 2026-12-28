// Package fss3900 manages FS S3900 switches through their web, as a browser does, and reads the state of the
// SNMP agent from their console, which the web does not show.
package fss3900

import (
	"context"
	"encoding/base64"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/device/switches"
	"github.com/inode64/netbrida/internal/secret"
	"github.com/inode64/netbrida/internal/transport/web"
)

const (
	// maxFailures is when the switch locks the login.
	maxFailures = 5
	saveTimeout = 180 * time.Second
	loginPage   = "/login.asp"
	logoPage    = "/logo.asp"
	cookieName  = "token"
)

var (
	failures = regexp.MustCompile(`login_num="(\d+)"`)
	userID   = regexp.MustCompile(`ids\[(\d+)\]="([^"]*)"`)
	alerts   = regexp.MustCompile(`alert\([^)]*\)`)
)

// Family is the web login of the FS S3900.
func Family() *switches.Family {
	return &switches.Family{CheckConsole: nil, CloseStale: nil, Login: login, Name: switches.FSS3900}
}

// Session is a logged-in web session, kept in the token cookie.
type Session struct {
	web *web.Session
}

// login checks first how many failed logins the switch counts (login_num in login.asp): it locks at five, so
// the last attempt is never spent. When the credentials are right, the answer is the management frameset.
//
//nolint:ireturn // Family.Login hides each family behind switches.Session.
func login(ctx context.Context, browser *web.Session, user, password string) (switches.Session, error) {
	page, err := browser.Get(ctx, loginPage, web.Follow(3)) //nolint:mnd // As curl -L would.
	if err != nil {
		return nil, err
	}

	count := failures.FindStringSubmatch(page.Text())
	if len(count) <= 1 {
		return nil, fmt.Errorf("%w: no login_num in login.asp", switches.ErrUnexpected)
	}

	failed, err := strconv.Atoi(count[1])
	if err != nil {
		return nil, fmt.Errorf("%w: login_num %q", switches.ErrUnexpected, count[1])
	}

	if maxFailures-failed <= 1 {
		return nil, fmt.Errorf("%w: %d of %d login failures; not trying again so as not to lock it",
			switches.ErrBlocked, failed, maxFailures)
	}

	response, err := browser.Post(ctx, "/LoginNamePass", web.Values("username", user, "password", password),
		web.Referer(browser.URL(loginPage)))
	session := &Session{web: browser}

	if err != nil {
		if session.Token() != "" {
			err = action.Logout(ctx, err, session.Logout) // The switch opened it before the rest was cut.
		}

		return nil, err
	}

	if !strings.Contains(response.Text(), "<frameset") {
		return nil, switches.ErrLogin
	}

	return session, nil
}

// Token is the session cookie.
func (s *Session) Token() string { return s.web.Cookie(cookieName) }

// ChangePassword does what Modify of the user does (umconfig.asp): the new password goes twice in base64,
// as the web sends it, which does not ask for the old one; the groups of the user are kept, from um.asp.
func (s *Session) ChangePassword(ctx context.Context, _ *secret.Masker, user, _, next string) error {
	users, err := s.web.Get(ctx, "/um.asp")
	if err != nil {
		return err
	}

	groups, err := Groups(users.Text(), user)
	if err != nil {
		return err
	}

	encoded := base64.StdEncoding.EncodeToString([]byte(next))

	response, err := s.web.Post(ctx, "/goform/WebAdminConfig", web.Values(
		"UserName", user, "Passwd1", encoded, "Passwd2", encoded, "passName", groups[0],
		"authenName", groups[1], "authorName", groups[2], "Action", "modify", "groupName", "",
		"fromPageTxt", "um.asp", "flags", "0",
	), web.Referer(s.web.URL("/umconfig.asp")))
	if err != nil {
		return err
	}

	return outcome(response)
}

// Save is Save All of the page header.
func (s *Session) Save(ctx context.Context) error {
	response, err := s.web.Post(ctx, "/goform/saveall", web.Values("write", "1"),
		web.Referer(s.web.URL(logoPage)), web.Timeout(saveTimeout))
	if err != nil {
		return err
	}

	return applied(response)
}

// Logout ends the session.
func (s *Session) Logout(ctx context.Context) error {
	_, err := s.web.Post(ctx, "/goform/LogoutForm", nil, web.Referer(s.web.URL(logoPage)))

	return err
}

// Groups returns the password, authentication and authorization groups of user in um.asp, empty when unset.
func Groups(page, user string) ([3]string, error) {
	var groups [3]string

	index := ""

	for _, match := range userID.FindAllStringSubmatch(page, -1) {
		if match[2] == user {
			index = match[1]

			break
		}
	}

	if index == "" {
		return groups, fmt.Errorf("%w: no user %s in the web", switches.ErrUnexpected, user)
	}

	for position, name := range []string{"passGroup", "authenGroup", "authorGroup"} {
		value := regexp.MustCompile(name + `\[` + index + `\]="([^"]*)"`).FindStringSubmatch(page)
		if len(value) > 1 {
			groups[position] = value[1]
		}
	}

	return groups, nil
}

// applied is outcome for what nothing reads back. The switch sends a request whose session ended to its login page,
// and does nothing of it.
func applied(response *web.Response) error {
	if strings.HasSuffix(response.Location, loginPage) {
		return fmt.Errorf("%w: the session ended before the switch did it", switches.ErrUnexpected)
	}

	return outcome(response)
}

// outcome accepts a 2xx or 3xx answer; otherwise the error carries the alerts of the page.
func outcome(response *web.Response) error {
	if response.Success() {
		return nil
	}

	return fmt.Errorf("%w: HTTP %d %s", switches.ErrUnexpected, response.Status,
		strings.Join(alerts.FindAllString(response.Text(), -1), " "))
}
