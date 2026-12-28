package supermicro

import (
	"context"
	"errors"
	"fmt"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/device/reach"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/transport/web"
)

// Requests of Maintenance > IPMI Configuration, as its page scripts send them.
const (
	configPage     = "/cgi/url_redirect.cgi?url_name=main_saveconf"
	configDownload = "/cgi/url_redirect.cgi?url_name=save_config.bin&url_type=file"
	configForm     = "url_name=save_config.bin&url_type=file"
	configReload   = "/cgi/load_IPMI_preserve_config.cgi"
	configField    = "form1"
	configSuffix   = ".bin"
	// configLimit is the largest file the page lets through.
	configLimit = 1 << 20
	// jsDate is how the pages write new Date() into a request, in UTC.
	jsDate = "Mon Jan 02 2006 15:04:05 GMT+0000"
)

var (
	saveRequest  = regexp.MustCompile(`var\s+url\s*=\s*'(/cgi/[A-Za-z_]+\.cgi)';\s*var\s+pars\s*=\s*'([^']*)'`)
	reloadAnswer = regexp.MustCompile(`RELOAD=([01])`)
	// htmlStart is a page where a file was expected, such as the login page of an expired session, which
	// firmware 3.78 starts with a comment.
	htmlStart = regexp.MustCompile(`(?i)^\s*<(?:!doctype|!--|html|head|script)`)
)

// backup asks the BMC to write its IPMI configuration and downloads it, as the page does.
func backup(ctx context.Context, req *action.Request) error {
	var data []byte

	err := withCGI(ctx, req, func(session *cgi) error {
		var err error

		data, err = session.saveConfig(ctx, req)

		return err
	})
	if errors.Is(err, action.ErrLogout) {
		// The file is what matters; the BMC frees the session at its timeout.
		req.Printf("%s: %v", req.Name, err)
	} else if err != nil {
		return err
	}

	path, err := uniform.SaveBackup(req, configSuffix, data)
	if err != nil {
		return err
	}

	req.Printf("%s: IPMI configuration saved in %s (%d bytes)", req.Name, path, len(data))

	return nil
}

func (c *cgi) saveConfig(ctx context.Context, req *action.Request) ([]byte, error) {
	page, err := c.get(ctx, configPage)
	if err != nil {
		return nil, err
	}

	path, body, err := saveConfigRequest(page.Text())
	if err != nil {
		return nil, err
	}

	response, err := c.post(ctx, path, body)
	if err != nil {
		return nil, err
	}

	if !response.Success() {
		return nil, fmt.Errorf("%w: %s answered HTTP %d", errUnexpected, path, response.Status)
	}

	// Firmware 3.7x opens the file by posting a form with the same fields; the rest follow a link.
	switch {
	case strings.Contains(page.Text(), `"`+configDownload+`"`):
		response, err = c.get(ctx, configDownload)
	case strings.Contains(page.Text(), "show_page_in_frame(url_name") &&
		strings.Contains(page.Text(), "'save_config.bin'"):
		response, err = c.post(ctx, "/cgi/url_redirect.cgi", configForm)
	default:
		return nil, fmt.Errorf("%w: the IPMI configuration page has no known download", errUnsupported)
	}

	if err != nil {
		return nil, err
	}

	return configFile(req, response)
}

// saveConfigRequest returns the request the page sends to make the BMC write its configuration file. Only
// the two known requests are sent: anything else on the page may act otherwise.
func saveConfigRequest(page string) (string, string, error) {
	for _, match := range saveRequest.FindAllStringSubmatch(page, -1) {
		switch {
		case match[1] == "/cgi/op.cgi" && match[2] == "op=main_saveipmi":
			return match[1], match[2], nil
		case match[1] == "/cgi/save_IPMI_config.cgi" && match[2] == "time_stamp=":
			// Sent as the page does, unencoded.
			return match[1], match[2] + time.Now().UTC().Format(jsDate), nil
		}
	}

	return "", "", fmt.Errorf("%w: the IPMI configuration page has no known save request", errUnsupported)
}

func configFile(req *action.Request, response *web.Response) ([]byte, error) {
	switch {
	case !response.Success():
		return nil, fmt.Errorf("%w: the configuration download answered HTTP %d %s", errUnexpected, response.Status,
			brief(req.Masker.Mask(response.Text()), briefLength))
	case htmlStart.Match(response.Body):
		return nil, fmt.Errorf("%w: the configuration download is a page: %s", errUnexpected,
			brief(req.Masker.Mask(response.Text()), briefLength))
	case len(response.Body) == 0 || len(response.Body) > configLimit:
		return nil, fmt.Errorf("%w: the configuration download has %d bytes", errUnexpected, len(response.Body))
	}

	return response.Body, nil
}

// restore sends a configuration file and waits for the BMC to restart and answer by Redfish.
func restore(ctx context.Context, req *action.Request) error {
	return restoreConfig(ctx, req, func(ctx context.Context) error {
		return waitReboot(ctx, req, resetDown, resetBack)
	})
}

// restoreConfig checks the file as the page does, sends it and waits with wait. The BMC restarts with the
// file, so the session is not closed once the BMC takes it.
func restoreConfig(ctx context.Context, req *action.Request, wait func(context.Context) error) error {
	name := filepath.Base(req.Args.String(uniform.ParamFile))
	if !strings.HasSuffix(name, configSuffix) {
		return fmt.Errorf("%w: the BMC takes only %s files", action.ErrArguments, configSuffix)
	}

	data, err := uniform.ReadRestore(req)
	if err != nil {
		return err
	}

	if len(data) > configLimit {
		return fmt.Errorf("%w: %s has %d bytes; the BMC takes up to %d", action.ErrArguments, name, len(data),
			configLimit)
	}

	if htmlStart.Match(data) {
		return fmt.Errorf("%w: %s is a web page, not a configuration", action.ErrArguments, name)
	}

	session, err := newCGI(req)
	if err != nil {
		return err
	}

	err = session.login(ctx, req)
	if err != nil {
		return err
	}

	err = session.reloadConfig(ctx, req, name, data)
	if err != nil {
		return action.Logout(ctx, err, session.logout)
	}

	err = wait(ctx)
	// A BMC that did not restart keeps the session.
	if errors.Is(err, reach.ErrNotDown) {
		return action.Logout(ctx, err, session.logout)
	}

	return err
}

func (c *cgi) reloadConfig(ctx context.Context, req *action.Request, name string, data []byte) error {
	page, err := c.get(ctx, configPage)
	if err != nil {
		return err
	}

	if !strings.Contains(page.Text(), "'"+configReload+"'") || !strings.Contains(page.Text(), `name="form1"`) {
		return fmt.Errorf("%w: the IPMI configuration page has no reload form", errUnsupported)
	}

	// The form carries the token only where the page has a field for it.
	var parts []web.Part
	if strings.Contains(page.Text(), `name="CSRF_TOKEN"`) {
		parts = append(parts, web.Part{Name: csrfField, Value: c.token, Path: "", File: "", Data: nil})
	}

	parts = append(parts, web.FileData(configField, name, data))

	response, err := c.web.PostMultipart(ctx, configReload, parts, c.options(uploadTimeout)...)
	if err != nil {
		return err
	}

	if !response.Success() {
		return fmt.Errorf("%w: %s answered HTTP %d", errUnexpected, configReload, response.Status)
	}

	// The page reads the outcome from the RELOAD cookie: 1 taken, 0 a damaged file.
	answer := reloadAnswer.FindStringSubmatch(strings.Join(response.Header.Values("Set-Cookie"), "\n") +
		"\nRELOAD=" + c.web.Cookie("RELOAD") + "\n" + response.Text())

	switch {
	case answer == nil:
		req.Printf("%s: the BMC did not confirm the file (HTTP %d %s); waiting for a restart anyway", req.Name,
			response.Status, brief(req.Masker.Mask(response.Text()), briefLength))
	case answer[1] == "0":
		return fmt.Errorf("%w: the BMC finds %s damaged", errUnexpected, name)
	default:
		req.Printf("%s: %s taken; the BMC restarts", req.Name, name)
	}

	return nil
}
