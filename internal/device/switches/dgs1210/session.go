// Package dgs1210 manages D-Link DGS-1210 switches through their web, as a browser does.
//
// Every form handler only takes POST: a GET to some of them changed the switch, and one left it without web
// until it rebooted. Only pages and the data scripts they load are read with GET.
package dgs1210

import (
	"context"
	"fmt"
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
	// gambitName is the form field that carries the token of the session or of a form, and gambitQuery how
	// the address of a page carries it.
	gambitName  = "Gambit"
	gambitQuery = "?" + gambitName + "="
)

var gambitField = regexp.MustCompile(`name="Gambit" value="([0-9A-F]{32,})"`)

// Family is the web login of the DGS-1210.
func Family() *switches.Family {
	return &switches.Family{CheckConsole: nil, CloseStale: nil, Login: login, Name: switches.DGS1210}
}

// Session is a logged-in web session. The login Gambit identifies it; each form carries its own Gambit,
// which the browser sends back with the form.
type Session struct {
	web    *web.Session
	gambit string
}

// login sends the user and password encrypted with the key of Encrypt.js. When it succeeds, homepage.htm
// answers with a form carrying the Gambit; otherwise with the login again. The switch allows few web
// sessions: without logging out, they fill up until they expire.
//
//nolint:ireturn // Family.Login hides each family behind switches.Session.
func login(ctx context.Context, browser *web.Session, user, password string) (switches.Session, error) {
	key, err := browser.Get(ctx, "/Encrypt.js")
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

	response, err := browser.Post(ctx, "/homepage.htm", web.Values(
		"pelican_ecryp", encryptedUser, "pinkpanther_ecryp", encryptedPassword,
		"BrowsingPage", "index_redirect.htm", "currlang", "0", "changlang", "0",
	))
	if err != nil {
		return nil, err
	}

	match := gambitField.FindStringSubmatch(response.Text())
	if match == nil {
		if strings.Contains(response.Text(), "Maximum number of sessions") {
			return nil, fmt.Errorf("%w: the switch has no free web session", switches.ErrBlocked)
		}

		return nil, switches.ErrLogin
	}

	return &Session{web: browser, gambit: match[1]}, nil
}

// Token is the login Gambit.
func (s *Session) Token() string { return s.gambit }

// ChangePassword uses Password Access Control, which changes the password of the logged-in user. Its
// answer does not tell success apart: logging in again does.
func (s *Session) ChangePassword(ctx context.Context, masker *secret.Masker, _, current, next string) error {
	response, err := s.post(ctx, "Password_Access_Control.htm", "Password.js", web.Values(
		"FormName", "pass_set", "old_pass", current, "new_pass", next, "renew_pass", next, "over", "",
	))
	if err != nil {
		return err
	}

	if !response.Success() {
		return fmt.Errorf("%w: HTTP %d: %s", switches.ErrUnexpected, response.Status,
			switches.Brief(masker.Mask(response.Text()), briefLength))
	}

	return nil
}

// Save saves into the configuration the switch boots with: it keeps two and not always the first.
func (s *Session) Save(ctx context.Context) error {
	configID, err := s.bootConfig(ctx)
	if err != nil {
		return err
	}

	response, err := s.post(ctx, "Save_Config.htm", "SaveConfig.js", web.Values("SaveConfigID", configID),
		web.Timeout(saveTimeout))
	if err != nil {
		return err
	}

	if !strings.Contains(response.Text(), "saved successfully") {
		return fmt.Errorf("%w: saving config_id %s answers %s", switches.ErrUnexpected, configID,
			switches.Brief(response.Text(), briefLength))
	}

	return nil
}

// Logout ends the session as the logout link does.
func (s *Session) Logout(ctx context.Context) error {
	_, err := s.web.Post(ctx, "/homepage.htm", web.Values(gambitName, s.gambit, "BrowsingPage", "logout"),
		web.Referer(s.web.URL("/iss/top_dlink.htm")))

	return err
}

// Images is the firmware and configuration table of Multi_Image.js.
type Images struct {
	// Flags and Versions of image 1 and 2; a flag with c marks the image in use.
	Flags, Versions [2]string
	BootImage       string
	BootConfig      string
	// Lines are the Multi_Image and Boot_Up variables as the script has them.
	Lines []string
}

var (
	// imageLine is a Multi_Image or Boot_Up variable, with the name in its first group; the scripts of this
	// firmware write "var Name = [" or "var Name= [".
	imageLine = regexp.MustCompile(`(?m)^var ((?:Multi_Image|Boot_Up)\S*?) *=.*$`)
	quoted    = regexp.MustCompile(`'([^']*)'`)
	bootImage = regexp.MustCompile(`Boot_Up_Image *= *(\d)`)
	bootCfg   = regexp.MustCompile(`Boot_Up_Config *= *(\d)`)
)

// Images reads the firmware and configuration table.
func (s *Session) Images(ctx context.Context) (*Images, error) {
	text, err := s.data(ctx, "Multi_Image.js")
	if err != nil {
		return nil, err
	}

	return parseImages(text), nil
}

// parseImages reads the image table of Multi_Image.js.
func parseImages(text string) *Images {
	images := new(Images)
	index := map[string]int{"Multi_Image": 0, "Multi_Image2": 1}

	for _, match := range imageLine.FindAllStringSubmatch(text, -1) {
		images.Lines = append(images.Lines, match[0])

		position, image := index[match[1]]

		values := quoted.FindAllStringSubmatch(match[0], -1)
		if image && len(values) >= 2 {
			images.Flags[position], images.Versions[position] = values[0][1], values[1][1]
		}
	}

	if match := bootImage.FindStringSubmatch(text); match != nil {
		images.BootImage = match[1]
	}

	if match := bootCfg.FindStringSubmatch(text); match != nil {
		images.BootConfig = match[1]
	}

	return images
}

// bootConfig is the configuration the switch boots with, which saving, backup and restore need. A page without
// Boot_Up_Config, such as the login page of a session the switch dropped, names none.
func (s *Session) bootConfig(ctx context.Context) (string, error) {
	images, err := s.Images(ctx)
	if err != nil {
		return "", err
	}

	if images.BootConfig == "" {
		return "", fmt.Errorf("%w: no Boot_Up_Config in Multi_Image.js", switches.ErrUnexpected)
	}

	return images.BootConfig, nil
}

// formGambit loads page and returns the Gambit of its form.
func (s *Session) formGambit(ctx context.Context, page string) (string, error) {
	response, err := s.web.Get(ctx, "/iss/"+page+gambitQuery+s.gambit)
	if err != nil {
		return "", err
	}

	match := gambitField.FindStringSubmatch(response.Text())
	if match == nil {
		return "", fmt.Errorf("%w: no form in %s", switches.ErrUnexpected, page)
	}

	return match[1], nil
}

// post submits the form of page to the handler script, as the browser does: with the Gambit of that form,
// which also replaces GAMBIT in the handler path.
func (s *Session) post(
	ctx context.Context, page, handler string, fields web.Form, options ...web.Option,
) (*web.Response, error) {
	gambit, err := s.formGambit(ctx, page)
	if err != nil {
		return nil, err
	}

	return s.submit(ctx, gambit, page, handler, fields, options...)
}

// submit is post with the Gambit of the form of page already read.
func (s *Session) submit(
	ctx context.Context, gambit, page, handler string, fields web.Form, options ...web.Option,
) (*web.Response, error) {
	form := append(web.Values(gambitName, gambit), fields...)
	options = append([]web.Option{web.Referer(s.web.URL("/iss/" + page + gambitQuery + gambit))}, options...)

	return s.web.Post(ctx, "/iss/specific/"+strings.ReplaceAll(handler, "GAMBIT", gambit), form, options...)
}

// apply is post for a form whose refusal nothing else would tell: the data scripts read after it do not say it.
func (s *Session) apply(ctx context.Context, req *action.Request, what, page, handler string, fields web.Form) error {
	response, err := s.post(ctx, page, handler, fields)
	if err != nil {
		return err
	}

	req.Printf("%s: %s -> HTTP %d", req.Name, what, response.Status)

	if !response.Success() {
		return fmt.Errorf("%w: HTTP %d to %s, not saved", switches.ErrUnexpected, response.Status, what)
	}

	return nil
}

// data reads a data script the pages load, without carriage returns.
func (s *Session) data(ctx context.Context, script string) (string, error) {
	response, err := s.web.Get(ctx, "/iss/specific/"+script+gambitQuery+s.gambit)
	if err != nil {
		return "", err
	}

	return strings.ReplaceAll(response.Text(), "\r", ""), nil
}

// with opens a session, runs work and logs out.
func with(ctx context.Context, req *action.Request, work func(*Session) error) error {
	return switches.WithSession(ctx, req, Family(), work)
}
