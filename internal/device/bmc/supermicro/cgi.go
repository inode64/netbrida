package supermicro

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/transport/web"
)

const (
	loginTimeout  = 30 * time.Second
	cgiTimeout    = 60 * time.Second
	uploadTimeout = 15 * time.Minute
	topMenu       = "/cgi/url_redirect.cgi?url_name=topmenu"
	formType      = "application/x-www-form-urlencoded"
	csrfField     = "CSRF_TOKEN"
	defaultWidth  = 250
)

var (
	csrfInsert = regexp.MustCompile(`SmcCsrfInsert *\( *"CSRF_TOKEN", *"([^"]+)"`)
	references = regexp.MustCompile(`[A-Za-z0-9_./-]+\.(?:js|cgi|html?)|url_name=[a-z_0-9]+`)
)

// cgi is a logged-in session with the BMC web: the SID cookie and the CSRF token its pages add to forms.
type cgi struct {
	web   *web.Session
	token string
}

func newCGI(req *action.Request) (*cgi, error) {
	session, err := web.NewWithTLS(req.Address(), req.Device.TLS.CAFile, req.Device.TLS.SkipVerify)
	if err != nil {
		return nil, err
	}

	session.UseHTTPS()

	return &cgi{web: session, token: ""}, nil
}

// Close logs out, for action.Keep.
func (c *cgi) Close(ctx context.Context) error { return c.logout(ctx) }

// login posts the credentials and reads the CSRF token of the top menu; a BMC that accepts them sets the
// SID cookie.
func (c *cgi) login(ctx context.Context, req *action.Request) error {
	password, err := req.Password()
	if err != nil {
		return err
	}

	response, err := c.web.Post(ctx, "/cgi/login.cgi", web.Values("name", req.User(), "pwd", password),
		web.Timeout(loginTimeout))

	sid := c.web.Cookie("SID")
	if sid == "" {
		if err != nil {
			return err
		}

		// Seen on firmware 3.78.04: after four logins within about 20 minutes, logged out or not, it
		// refuses further logins the same way it refuses a wrong password.
		return fmt.Errorf("%w: web login (HTTP %d): wrong credentials, or no free web session; "+
			"some firmware frees sessions only about 20 minutes after logout", errRefused, response.Status)
	}

	req.Masker.Add(sid, "<SID>")

	// The login first clears SID with an expiry date Go cannot read and no path, so the jar keeps an empty
	// SID for /cgi and sends it before the real one, which makes every page answer as a timed-out session.
	c.web.ResetCookies()
	c.web.SetCookie("SID", sid)

	// The BMC opened the session even if the rest of its answer did not arrive.
	if err != nil {
		return action.Logout(ctx, err, c.logout)
	}

	menu, err := c.get(ctx, topMenu)
	if err != nil {
		return action.Logout(ctx, err, c.logout)
	}

	if match := csrfInsert.FindStringSubmatch(menu.Text()); match != nil {
		c.token = match[1]
		req.Masker.Add(c.token, "<CSRF>")
	}

	return nil
}

func (c *cgi) options(timeout time.Duration) []web.Option {
	options := []web.Option{web.Referer(c.web.URL(topMenu)), web.Timeout(timeout)}
	if c.token != "" {
		options = append(options, web.Header(csrfField, c.token))
	}

	return options
}

func (c *cgi) get(ctx context.Context, path string) (*web.Response, error) {
	return c.web.Get(ctx, path, c.options(cgiTimeout)...)
}

// post sends body as it is, as curl --data does: some handlers take parentheses and spaces unencoded.
func (c *cgi) post(ctx context.Context, path, body string) (*web.Response, error) {
	return c.web.Do(ctx, http.MethodPost, path, formType, []byte(body), c.options(cgiTimeout)...)
}

func (c *cgi) logout(ctx context.Context) error {
	_, err := c.get(ctx, "/cgi/logout.cgi")

	return err
}

func loginCGI(ctx context.Context, req *action.Request) (*cgi, error) {
	session, err := newCGI(req)
	if err != nil {
		return nil, err
	}

	err = session.login(ctx, req)
	if err != nil {
		return nil, err
	}

	return session, nil
}

// withCGI runs work logged in to the BMC web, with the session an earlier run left when the process keeps
// them: firmware 3.78.04 refuses the fifth login within about 20 minutes, logged out or not.
func withCGI(ctx context.Context, req *action.Request, work func(*cgi) error) error {
	return action.Keep(ctx, req, "web", func(ctx context.Context) (*cgi, error) {
		return loginCGI(ctx, req)
	}, work)
}

func webSpec() *action.Spec {
	return &action.Spec{
		Run: webGet, Kind: config.KindBMC, Name: "web", Families: families(), Change: nil, Level: config.LevelAdmin,
		Summary: "Log in to the BMC web and GET each path with the session and the CSRF token of the top menu, " +
			"listing the pages, scripts and url_name targets each one names, or showing it with show; then " +
			"log out. Only GET pages: CGI handlers may act on a GET.",
		Params: []action.Param{
			{Name: "paths", Description: "Paths to request, one per line.", Type: action.Lines, Required: true},
			{
				Name:        "show",
				Description: "Show the pages instead of listing what they name.",
				Type:        action.Boolean,
				Required:    false,
			},
			{
				Name: "width", Description: "With show, cut lines to this many characters (default 250).",
				Type: action.Integer, Required: false,
			},
		},
	}
}

func checkPath(path string) error {
	if !strings.HasPrefix(path, "/") || strings.ContainsAny(path, " \r\n") {
		return fmt.Errorf("%w: %q is not a path on the BMC", action.ErrArguments, path)
	}

	return nil
}

func webGet(ctx context.Context, req *action.Request) error {
	paths := req.Args.Lines("paths")
	for _, path := range paths {
		err := checkPath(path)
		if err != nil {
			return err
		}
	}

	width := req.Args.Int("width")
	if width <= 0 {
		width = defaultWidth
	}

	session, err := loginCGI(ctx, req)
	if err != nil {
		return err
	}

	req.Printf("csrf: %t", session.token != "")

	return action.Logout(ctx, session.show(ctx, req, paths, width), session.logout)
}

func (c *cgi) show(ctx context.Context, req *action.Request, paths []string, width int) error {
	for _, path := range paths {
		response, err := c.get(ctx, path)
		if err != nil {
			return err
		}

		req.Printf("===== %s (HTTP %d)", path, response.Status)

		text := strings.ReplaceAll(response.Text(), "\r", "")
		if !req.Args.Bool("show") {
			found := references.FindAllString(text, -1)
			slices.Sort(found)
			req.Printf("%s", strings.Join(slices.Compact(found), " "))

			continue
		}

		for line := range strings.SplitSeq(text, "\n") {
			uniform.PrintCut(req, line, width)
		}
	}

	return nil
}

// state is the session kept between firmware phases.
type state struct {
	SID   string `json:"sid"`
	Token string `json:"token"`
}

// stateDir holds the session and the pages of the firmware update of one BMC, inside the backups directory
// so every file netbrida writes stays in one configured place.
func stateDir(req *action.Request) string {
	return filepath.Join(req.Backups(), "bmc-firmware-"+req.Name)
}

func (c *cgi) save(req *action.Request) error {
	dir := stateDir(req)

	err := os.MkdirAll(dir, 0o700)
	if err != nil {
		return fmt.Errorf("firmware state: %w", err)
	}

	data, err := json.Marshal(state{SID: c.web.Cookie("SID"), Token: c.token})
	if err == nil {
		err = os.WriteFile(filepath.Join(dir, "session.json"), data, 0o600)
	}

	if err != nil {
		return fmt.Errorf("firmware state: %w", err)
	}

	return nil
}

var errNoSession = errors.New("no firmware session: run the prepare phase first")

// resume restores the session saved by an earlier phase.
func resume(req *action.Request) (*cgi, error) {
	data, err := os.ReadFile(filepath.Join(stateDir(req), "session.json"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, errNoSession
	}

	if err != nil {
		return nil, fmt.Errorf("firmware state: %w", err)
	}

	saved := new(state)

	err = json.Unmarshal(data, saved)
	if err != nil || saved.SID == "" || saved.Token == "" {
		return nil, errNoSession
	}

	req.Masker.Add(saved.SID, "<SID>")
	req.Masker.Add(saved.Token, "<CSRF>")

	session, err := newCGI(req)
	if err != nil {
		return nil, err
	}

	session.web.SetCookie("SID", saved.SID)
	session.token = saved.Token

	return session, nil
}
