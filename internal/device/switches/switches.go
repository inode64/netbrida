// Package switches holds what every switch family shares: recognizing the family from the login page, a
// logged-in web session, the password change, saving the configuration and the console.
//
// Each family lives in its own package and provides a Family: how to log in, change the password, save
// and log out through its web, plus its own functions.
package switches

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/secret"
	"github.com/inode64/netbrida/internal/transport/web"
)

// Family names, as configurations write them.
const (
	TPLinkLegacy = "tplink-legacy"
	TPLinkNew    = "tplink-new"
	DGS1510      = "dlink-dgs1510"
	DGS1210      = "dlink-dgs1210"
	DGS2000      = "dlink-dgs2000"
	FSS3900      = "fs-s3900"
	FSIES3110    = "fs-ies3110"
	SwOS         = "mikrotik-swos"
	// Unknown is the detection result for a page no family recognizes.
	Unknown = "unknown"
)

// Names lists every switch family.
func Names() []string {
	return []string{TPLinkLegacy, TPLinkNew, DGS1510, DGS1210, DGS2000, FSS3900, FSIES3110, SwOS}
}

// Login errors. ErrLogin means the credentials were refused; ErrBlocked means the switch refused for
// another reason, such as a lockout or full sessions, so trying other credentials would only make it worse.
var (
	ErrLogin      = errors.New("login refused")
	ErrBlocked    = errors.New("login blocked")
	ErrUnexpected = errors.New("unexpected answer from the switch")
	ErrMismatch   = errors.New("switch family mismatch")
)

// Session is a logged-in web session of one family.
type Session interface {
	// ChangePassword gives user the next password; some families need the current one. An error that quotes the
	// start of an answer hides the passwords with masker before the cut: part of one is no longer recognized.
	ChangePassword(ctx context.Context, masker *secret.Masker, user, current, next string) error
	// Save stores the running configuration as the one the switch boots with.
	Save(ctx context.Context) error
	// Logout ends the session, freeing one of the few slots switches allow.
	Logout(ctx context.Context) error
	// Token is the session token pages carry in their URLs, hidden in output; empty when none.
	Token() string
}

// Family is how one switch family logs in through its web.
type Family struct {
	// CloseStale ends a session left open from this host, for families that track sessions by address
	// and would accept the next login without checking the password; nil when not needed.
	CloseStale func(ctx context.Context, w *web.Session) error
	// Login opens a session; it returns ErrLogin for refused credentials and ErrBlocked when the
	// switch must not be tried again.
	Login func(ctx context.Context, w *web.Session, user, password string) (Session, error)
	// CheckConsole logs in to the console and out, for families whose console tells a refused login from a
	// slow one; nil when check cannot use the console.
	CheckConsole func(ctx context.Context, req *action.Request) error
	Name         string
}

// Conn is an open web session with a switch.
type Conn struct {
	Web     *web.Session
	Session Session
}

// Close logs out.
func (c *Conn) Close(ctx context.Context) error {
	return c.Session.Logout(ctx)
}

// Open checks that the switch answers like family, closes any stale session and logs in with the
// credentials of the device.
func Open(ctx context.Context, req *action.Request, family *Family) (*Conn, error) {
	password, err := req.Password()
	if err != nil {
		return nil, err
	}

	return OpenAs(ctx, req, family, req.User(), password)
}

// OpenAs is Open with other credentials.
func OpenAs(ctx context.Context, req *action.Request, family *Family, user, password string) (*Conn, error) {
	session, err := web.NewWithTLS(req.Address(), req.Device.TLS.CAFile, req.Device.TLS.SkipVerify)
	if err != nil {
		return nil, err
	}

	detected, err := Detect(ctx, session)
	if err != nil {
		return nil, err
	}

	if detected != Unknown && detected != family.Name {
		return nil, fmt.Errorf("%w: %s answers like %s, not %s", ErrMismatch, req.Name, detected, family.Name)
	}

	return login(ctx, req, session, family, user, password)
}

func login(
	ctx context.Context, req *action.Request, session *web.Session, family *Family, user, password string,
) (*Conn, error) {
	if family.CloseStale != nil {
		err := family.CloseStale(ctx, session)
		if err != nil {
			return nil, fmt.Errorf("close the previous session: %w", err)
		}
	}

	logged, err := family.Login(ctx, session, user, password)
	if err != nil {
		return nil, fmt.Errorf("%s (%s): %w", req.Name, family.Name, err)
	}

	req.Masker.Add(logged.Token(), "<TOKEN>")

	return &Conn{Web: session, Session: logged}, nil
}

// webSession is the kind of session With keeps between runs.
const webSession = "web"

// With runs work logged in to the web of the switch: with the session an earlier run left, when the process
// keeps them (action.Keep), else with a new one it logs out of afterwards, also when work fails.
func With(ctx context.Context, req *action.Request, family *Family, work func(*Conn) error) error {
	return action.Keep(ctx, req, webSession, func(ctx context.Context) (*Conn, error) {
		return Open(ctx, req, family)
	}, work)
}

// WithSession is With for a family whose functions work on its own session type, S.
func WithSession[S Session](ctx context.Context, req *action.Request, family *Family, work func(S) error) error {
	return With(ctx, req, family, func(conn *Conn) error {
		session, matches := conn.Session.(S)
		if !matches {
			return fmt.Errorf("%w: not a %s session", ErrUnexpected, family.Name)
		}

		return work(session)
	})
}

// Ending runs work logged in with a new session that ends with it, as a reboot or a restore ends the sessions of
// a switch: only when work fails does it log out.
func Ending[S Session](ctx context.Context, req *action.Request, family *Family, work func(S) error) error {
	conn, err := Open(ctx, req, family)
	if err != nil {
		return err
	}

	session, matches := conn.Session.(S)
	if matches {
		err = work(session)
	} else {
		err = fmt.Errorf("%w: not a %s session", ErrUnexpected, family.Name)
	}

	if err != nil {
		return action.Logout(ctx, err, conn.Close)
	}

	return nil
}

// Detect recognizes the family of a switch from its web root, switching the session to HTTPS when the
// switch only answers properly there.
func Detect(ctx context.Context, session *web.Session) (string, error) {
	page, err := root(ctx, session)
	if err != nil {
		return "", err
	}

	// Some firmware (Omada SG3210 3.20.26) serves over HTTP only a JavaScript jump to HTTPS.
	if strings.Contains(page, `location.href="https://`) {
		session.UseHTTPS()

		page, err = root(ctx, session)
		if err != nil {
			return "", err
		}
	}

	return classify(ctx, session, page)
}

func root(ctx context.Context, session *web.Session) (string, error) {
	const redirects = 3 // As curl --max-redirs 3.

	response, err := session.Get(ctx, "/", web.Follow(redirects))
	if session.WantsHTTPS(response, err) {
		response, err = session.GetOverHTTPS(ctx, "/", err, web.Follow(redirects))
	}

	if err != nil {
		return "", fmt.Errorf("web of %s: %w", session.Host(), err)
	}

	return response.Text(), nil
}

func classify(ctx context.Context, session *web.Session, page string) (string, error) {
	switch {
	// With a session already open from this address the root serves the frameset, not the login.
	case containsAny(page, "/logon/LogonRpm.htm", "/userRpm/Menu.htm", `"frames/Menu.htm"`):
		return TPLinkLegacy, nil
	// TP-Link routers and access points share the su.js web of the new switches, but log in through LuCI,
	// which no switch uses.
	case strings.Contains(page, "js/su/su.js") && !strings.Contains(page, "/cgi-bin/luci"):
		err := preferHTTPS(ctx, session)
		if err != nil {
			return "", err
		}

		return TPLinkNew, nil
	case strings.Contains(page, "MikroTik SwOS") && strings.Contains(page, "/sys.b"):
		return SwOS, nil
	case strings.Contains(page, "login_view.js"):
		return DGS2000, nil
	case strings.Contains(page, "encryptedpw"):
		return DGS1210, nil
	case strings.Contains(page, "UsernamePassword") && strings.Contains(page, "login.asp"):
		return FSS3900, nil
	case strings.Contains(page, "lib/deviceid.js") && strings.Contains(page, "/config/login"):
		return FSIES3110, nil
	}

	// The header carries a version after the name, as in "Management Switch Web Server 0.01".
	response, err := session.Do(ctx, http.MethodHead, "/", "", nil)
	if err != nil {
		return "", fmt.Errorf("the web of %s has the login page of no family, and did not give its header: %w",
			session.Host(), err)
	}

	if strings.HasPrefix(strings.ToLower(response.Header.Get("Server")), "management switch web server") {
		return DGS1510, nil
	}

	return Unknown, nil
}

// preferHTTPS probes the TP-Link web: some firmware refuses logins over HTTP.
// A certificate error must not turn a failed HTTPS probe into a plaintext login.
func preferHTTPS(ctx context.Context, session *web.Session) error {
	if session.HTTPS() {
		return nil
	}

	// Keep the same transport and trust store when probing HTTPS.
	secure := *session
	secure.UseHTTPS()

	response, err := secure.Get(ctx, "/", web.Timeout(10*time.Second)) //nolint:mnd // A quick probe.

	_, invalidCertificate := errors.AsType[*tls.CertificateVerificationError](err)
	if invalidCertificate {
		return err
	}

	if err == nil && strings.Contains(response.Text(), "js/su/su.js") {
		session.UseHTTPS()
	}

	return nil
}

func containsAny(text string, needles ...string) bool {
	return slices.ContainsFunc(needles, func(needle string) bool { return strings.Contains(text, needle) })
}
