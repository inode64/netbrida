// Package dgs1510 manages D-Link DGS-1510 switches: password, saving, backup, restore and reboot through their
// web, as a browser does, and the time, interfaces, uptime, SNMP agent and port descriptions through their
// telnet console.
package dgs1510

import (
	"context"
	"crypto/md5"  //nolint:gosec // The login page hashes the password with MD5 among others; not our choice.
	"crypto/sha1" //nolint:gosec // The same: SHA-1 is one of the three hashes the login sends.
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"hash"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/device/switches"
	"github.com/inode64/netbrida/internal/secret"
	"github.com/inode64/netbrida/internal/transport/web"
)

const (
	saveTimeout = 180 * time.Second
	briefLength = 160
	loginPage   = "/www/login.html"
	cookieName  = "RpWebID"
)

// ErrEncrypted reports a web that asks for the login encrypted with AES (remote other than 0), which is not
// implemented. It is not a refused password, so no other credential is tried.
var ErrEncrypted = errors.New("the web asks for an AES-encrypted login, which is not implemented")

var (
	sequenceVar = regexp.MustCompile(`sequence='([^']*)'`)
	remoteVar   = regexp.MustCompile(`remote='([^']*)'`)
	userRow     = regexp.MustCompile(`\['([^']*)','(\d+)'`)
	promptText  = regexp.MustCompile(`"[^"]*"`)
)

// Family is the web login of the DGS-1510.
func Family() *switches.Family {
	return &switches.Family{CheckConsole: nil, CloseStale: nil, Login: login, Name: switches.DGS1510}
}

// Session is a logged-in web session, identified by the RpWebID cookie.
type Session struct {
	web *web.Session
	id  string
}

// LoginHashes returns sequence1, sequence2 and sequence3 of the login form: for SHA-256, SHA-1 and MD5 of the
// password, base64(SHA-256(base64(hash) + sequence)), sequence being the one-time value of DataStore/login.js.
// The web never sends the password itself.
func LoginHashes(password, sequence string) [3]string {
	encode := base64.StdEncoding.EncodeToString

	var hashes [3]string

	for index, newHash := range []func() hash.Hash{sha256.New, sha1.New, md5.New} {
		inner := newHash()
		inner.Write([]byte(password)) //nolint:errcheck // Hash writes do not fail.

		outer := sha256.Sum256([]byte(encode(inner.Sum(nil)) + sequence))
		hashes[index] = encode(outer[:])
	}

	return hashes
}

// login sends the hashes with the one-time sequence. When they are right the web redirects to acctReplyMsg
// with the RpWebID of the session, which then goes in a cookie; otherwise to errorpage.html.
//
//nolint:ireturn // Family.Login hides each family behind switches.Session.
func login(ctx context.Context, browser *web.Session, user, password string) (switches.Session, error) {
	script, err := browser.Get(ctx, "/DataStore/login.js", web.Referer(browser.URL(loginPage)))
	if err != nil {
		return nil, err
	}

	sequence := sequenceVar.FindStringSubmatch(script.Text())
	if len(sequence) < 2 || sequence[1] == "" {
		return nil, fmt.Errorf("%w: no login sequence in DataStore/login.js", switches.ErrUnexpected)
	}

	if remote := remoteVar.FindStringSubmatch(script.Text()); len(remote) < 2 || remote[1] != "0" {
		return nil, ErrEncrypted
	}

	hashes := LoginHashes(password, sequence[1])

	response, err := browser.Post(ctx, "/form/Login", web.Values(
		"pn", user, "sequence0", sequence[1], "sequence1", hashes[0], "sequence2", hashes[1],
		"sequence3", hashes[2], "btnLogin", "Login",
	), web.Referer(browser.URL(loginPage)))
	if err != nil {
		return nil, err
	}

	// A refused password also comes as a redirection: an answer that is an error is the web failing.
	if !response.Success() {
		return nil, fmt.Errorf("%w: the login answered HTTP %d", switches.ErrUnexpected, response.Status)
	}

	webID := sessionID(response.Location)
	if webID == "" {
		return nil, switches.ErrLogin
	}

	session := &Session{web: browser, id: webID}

	reply, err := browser.Get(ctx, "/html/acctReplyMsg.html?RpWebID="+webID,
		web.Referer(browser.URL("/www/main.html?RpWebID="+webID)))
	// The logout of a login that fails here needs it too.
	browser.SetCookie(cookieName, webID)

	if err == nil && reply.Status != http.StatusOK {
		err = fmt.Errorf("HTTP %d", reply.Status) //nolint:err113 // Wrapped below.
	}

	if err != nil {
		// The error has the URL, and the output only hides the token of a login that ended well.
		err = fmt.Errorf("%w: the page after the login: %s", switches.ErrUnexpected,
			strings.ReplaceAll(err.Error(), webID, "<RpWebID>"))

		return nil, action.Logout(ctx, err, session.Logout)
	}

	return session, nil
}

// sessionID returns the RpWebID of a redirect to acctReplyMsg, empty for any other redirect.
func sessionID(location string) string {
	if !strings.Contains(location, "acctReplyMsg") {
		return ""
	}

	_, webID, found := strings.Cut(location, cookieName+"=")
	if !found {
		return ""
	}

	webID, _, _ = strings.Cut(webID, "&")
	webID, _, _ = strings.Cut(webID, ";")

	return webID
}

// Token is the RpWebID of the session.
func (s *Session) Token() string { return s.id }

// ChangePassword does what Apply in User Accounts does: it adds the user again with its privilege, from
// 990_user_account.js, and the password in plain text (type 0), without asking for the old one. The answer
// always redirects to errorpage.html, which only shows the notice of prompt_msg.js, so logging in with the
// new password is what tells success.
func (s *Session) ChangePassword(ctx context.Context, _ *secret.Masker, user, _, next string) error {
	accounts, err := s.web.Get(ctx, "/DataStore/990_user_account.js?index=0&pagesize=50")
	if err != nil {
		return err
	}

	privilege := ""

	for _, row := range userRow.FindAllStringSubmatch(accounts.Text(), -1) {
		if row[1] == user {
			privilege = row[2]

			break
		}
	}

	if privilege == "" {
		return fmt.Errorf("%w: no user %s in the web", switches.ErrUnexpected, user)
	}

	response, err := s.web.Post(ctx, "/form/User_Accounts_Apply", web.Values(
		"action", "0", "username", user, "privilege", privilege, "type", "0", "password", next,
	),
		web.Referer(s.web.URL("/www/iss/990_user_account.html")))
	if err != nil {
		return err
	}

	return s.outcome(ctx, response)
}

// Save is Save Configuration with an empty file name: the startup configuration.
func (s *Session) Save(ctx context.Context) error {
	response, err := s.web.Post(ctx, "/form/Save_Apply", web.Values("txtfile_name", ""),
		web.Referer(s.web.URL("/www/iss/369_save.html")), web.Timeout(saveTimeout))
	if err != nil {
		return err
	}

	return s.outcome(ctx, response)
}

// Logout ends the session.
func (s *Session) Logout(ctx context.Context) error {
	_, err := s.web.Post(ctx, "/form/Logout", nil, web.Referer(s.web.URL("/www/main.html?RpWebID="+s.id)))

	return err
}

// outcome accepts a 2xx or 3xx answer to a form; otherwise the error carries the notice the web shows.
func (s *Session) outcome(ctx context.Context, response *web.Response) error {
	if response.Success() {
		return nil
	}

	return fmt.Errorf("%w: HTTP %d: %s", switches.ErrUnexpected, response.Status, s.notice(ctx))
}

// notice is the message the web shows after a form, the first string of DataStore/prompt_msg.js.
func (s *Session) notice(ctx context.Context) string {
	response, err := s.web.Get(ctx, "/DataStore/prompt_msg.js")
	if err != nil {
		return err.Error()
	}

	quoted := promptText.FindString(response.Text())

	// As urllib.parse.unquote: a plus stays a plus.
	text, err := url.PathUnescape(strings.Trim(quoted, `"`))
	if err != nil {
		return switches.Brief(quoted, briefLength)
	}

	return text
}
