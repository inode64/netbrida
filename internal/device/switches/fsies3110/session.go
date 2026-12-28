// Package fsies3110 manages FS IES3110 switches: their Vitesse web is driven here as a browser does for the
// password, saving and backups, and their console (ICLI) for the rest.
package fsies3110

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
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
	saveTimeout = 120 * time.Second
	// maxSessionID bounds the session number the browser makes up.
	maxSessionID = 999999999
	maxLevel     = 15
)

var (
	mainFrame = regexp.MustCompile(`(?s)id="mainFrame".*src="sys.htm"`)
	endLine   = regexp.MustCompile(`(?m)^end\r?$`)
)

// Family is the web login of the FS IES3110.
func Family() *switches.Family {
	return &switches.Family{CheckConsole: nil, CloseStale: nil, Login: login, Name: switches.FSIES3110}
}

// Session is a logged-in web session: the session number the browser made up and the deviceid cookie.
type Session struct {
	web      *web.Session
	id       string
	deviceID string
}

// login sets what the browser pages set before the form: deviceid, base64 of user:password, and a session
// number of their own in seid and sesslid; the web requires both besides the login form. Too many requests
// (429) or an unavailable web (503) stop further attempts.
//
//nolint:ireturn // Family.Login hides each family behind switches.Session.
func login(ctx context.Context, browser *web.Session, user, password string) (switches.Session, error) {
	number, err := rand.Int(rand.Reader, big.NewInt(maxSessionID))
	if err != nil {
		return nil, fmt.Errorf("session number: %w", err)
	}

	sessionID := strconv.FormatInt(number.Int64()+1, 10)
	deviceID := base64.StdEncoding.EncodeToString([]byte(user + ":" + password))

	// URL-encoded as the pages do; base64 has no spaces, so + / and = are all QueryEscape changes.
	browser.SetCookie("deviceid", url.QueryEscape(deviceID))
	browser.SetCookie("seid", sessionID)
	browser.SetCookie("sesslid", sessionID)

	response, err := browser.Post(ctx, "/config/login", web.Values("username", user, "password", password),
		web.Follow(3)) //nolint:mnd // As curl -L --max-redirs 3.
	session := &Session{web: browser, id: sessionID, deviceID: deviceID}

	if err != nil {
		// The switch may have opened the session before its answer was cut, and does not tell.
		return nil, action.Logout(ctx, err, session.Logout)
	}

	if mainFrame.MatchString(response.Text()) {
		return session, nil
	}

	if response.Status == http.StatusTooManyRequests || response.Status == http.StatusServiceUnavailable {
		return nil, fmt.Errorf("%w: HTTP %d", switches.ErrBlocked, response.Status)
	}

	return nil, switches.ErrLogin
}

// Token is the deviceid value, which carries the password in base64.
func (s *Session) Token() string { return s.deviceID }

// ChangePassword edits the user with its id and privilege level from /stat/users.
func (s *Session) ChangePassword(ctx context.Context, _ *secret.Masker, user, _, next string) error {
	users, err := s.web.Get(ctx, "/stat/users")
	if err != nil {
		return err
	}

	userID, level, err := User(users.Text(), user)
	if err != nil {
		return err
	}

	response, err := s.web.Post(ctx, "/config/user_config", web.Values(
		"user", userID, "username", user, "password1", next, "password2", next, "priv_level", level,
	))
	if err != nil {
		return err
	}

	if response.Status != http.StatusOK && response.Status != http.StatusFound {
		return fmt.Errorf("%w: HTTP %d", switches.ErrUnexpected, response.Status)
	}

	return nil
}

// Save copies the running configuration to the startup one. An HTTP 200 proves nothing, since the login page
// answers so too: the running configuration must download whole (ending in an end line) and the startup
// one must match it afterwards, which also catches an expired session or a flash error.
func (s *Session) Save(ctx context.Context) error {
	running, err := s.download(ctx, "running-config")
	if err != nil {
		return err
	}

	if !endLine.Match(running) {
		return fmt.Errorf("%w: the running configuration does not download whole", switches.ErrUnexpected)
	}

	response, err := s.web.Post(ctx, "/config/icfg_conf_save", web.Values("save", "0", "skip_save", ""),
		web.Timeout(saveTimeout))
	if err != nil {
		return err
	}

	if !response.Success() {
		return fmt.Errorf("%w: saving answers HTTP %d", switches.ErrUnexpected, response.Status)
	}

	startup, err := s.download(ctx, "startup-config")
	if err != nil {
		return err
	}

	if !bytes.Equal(running, startup) {
		return fmt.Errorf("%w: the startup configuration differs from the running one after saving",
			switches.ErrUnexpected)
	}

	return nil
}

// Logout ends the session; type tells the web whether it was reached over HTTPS.
func (s *Session) Logout(ctx context.Context) error {
	kind := "0"
	if s.web.HTTPS() {
		kind = "1"
	}

	_, err := s.web.Get(ctx, "/stat/logout", web.Query(web.Values("type", kind, "sessid", s.id)))

	return err
}

func (s *Session) download(ctx context.Context, file string) ([]byte, error) {
	response, err := s.web.Post(ctx, "/config/icfg_conf_download", web.Values(
		"file_name", file, "sid", "-1", "skip_save", "",
	))
	if err != nil {
		return nil, err
	}

	if !response.Success() {
		return nil, fmt.Errorf("%w: %s download answers HTTP %d", switches.ErrUnexpected, file, response.Status)
	}

	return response.Body, nil
}

// User returns the id and privilege level of user in /stat/users: rows separated by "|", each
// "id,name,level" with the name URL-encoded and the level from 0 to 15.
func User(table, user string) (string, string, error) {
	rows := strings.Split(table, "|")

	for _, row := range rows[1:] {
		fields := strings.Split(row, ",")
		if len(fields) != 3 { //nolint:mnd // Id, name and level.
			continue
		}

		name, err := url.PathUnescape(fields[1])
		if err != nil || name != user {
			continue
		}

		_, idErr := strconv.Atoi(fields[0])
		level, levelErr := strconv.Atoi(fields[2])

		if idErr != nil || levelErr != nil || level < 0 || level > maxLevel {
			break
		}

		return fields[0], fields[2], nil
	}

	return "", "", fmt.Errorf("%w: no user %s in the web", switches.ErrUnexpected, user)
}
