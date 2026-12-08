package supermicro

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/reach"
	"github.com/inode64/netbrida/internal/sleep"
	"github.com/inode64/netbrida/internal/transport/web"
)

const (
	phasePrepare  = "prepare"
	phaseIPMI     = "ipmi"
	phaseGet      = "get"
	phaseUpload   = "upload"
	phaseFlash    = "flash"
	phaseProgress = "progress"
	defaultLock   = "op=LOCK_UPLOAD_FW.XML&r=(0,0)"
	webPort       = "443"
	downLimit     = 20 * time.Minute
	backLimit     = 40 * time.Minute
	redfishTries  = 20
	redfishWait   = 20 * time.Second
	flashBrief    = 80
)

// The parameters of firmware, of which each phase takes its own.
const (
	paramPhase    = "phase"
	paramLock     = "lock"
	paramOp       = "op"
	paramData     = "data"
	paramPath     = "path"
	paramField    = "field"
	paramImage    = "image"
	paramOldStyle = "old_style"
)

var lockAnswer = regexp.MustCompile(`<LOCK_FW_UPLOAD[^>]*>`)

func firmwareSpec() *action.Spec {
	return &action.Spec{
		Run:      firmware,
		Kind:     config.KindBMC,
		Name:     "firmware",
		Families: families(),
		Change:   nil,
		Level:    config.LevelAdmin,
		Summary: "Update the BMC firmware through its web, one phase at a time so each step can be checked; " +
			"the session (cookie and CSRF token) is kept between phases in the backups directory. Phases: " +
			"prepare logs in, takes the update lock and saves the upload pages; ipmi posts op (and data) to " +
			"/cgi/ipmi.cgi; get shows path; upload sends image as field; flash presses Upgrade keeping the " +
			"configuration, SDR and SSL (so the address, users and SNMP stay), waits for the BMC to leave " +
			"the network and come back and shows its firmware, name and IPv4 by Redfish; progress shows " +
			"the upgrade progress.",
		Params: []action.Param{
			{
				Name: paramPhase, Description: "prepare, ipmi, get, upload, flash or progress.",
				Type: action.String, Required: true,
			},
			{
				Name: paramLock, Type: action.String, Required: false,
				Description: "prepare: the lock request (default " + defaultLock + "; old 3.7x firmware " +
					"sends LOCK_UPLOAD_FW.XML=(0,0) without op=).",
			},
			{
				Name: paramOp, Type: action.String, Required: false,
				Description: "ipmi: the operation; one with = is sent as it is.",
			},
			{Name: paramData, Description: "ipmi: more fields, such as r=(0,0).", Type: action.String, Required: false},
			{Name: paramPath, Description: "get: the path to show.", Type: action.String, Required: false},
			{
				Name:        paramField,
				Description: "upload: the form field of the image.",
				Type:        action.String,
				Required:    false,
			},
			{
				Name:        paramImage,
				Description: "upload: the firmware file on this host.",
				Type:        action.String,
				Required:    false,
			},
			{
				Name: paramOldStyle, Type: action.Boolean, Required: false,
				Description: "flash: old 3.7x firmware, which takes the upgrade at oem_firmware_update.cgi.",
			},
		},
	}
}

func firmware(ctx context.Context, req *action.Request) error {
	phase := req.Args.String(paramPhase)

	required := map[string][]string{
		phasePrepare: nil, phaseIPMI: {paramOp}, phaseGet: {paramPath}, phaseUpload: {paramField, paramImage},
		phaseFlash: nil, phaseProgress: nil,
	}

	needs, known := required[phase]
	if !known {
		return fmt.Errorf("%w: phase must be prepare, ipmi, get, upload, flash or progress, not %q",
			action.ErrArguments, phase)
	}

	for _, param := range needs {
		if req.Args.String(param) == "" {
			return fmt.Errorf("%w: the %s phase needs %s", action.ErrArguments, phase, param)
		}
	}

	if phase == phasePrepare {
		return prepare(ctx, req)
	}

	if phase == phaseGet {
		err := checkPath(req.Args.String(paramPath))
		if err != nil {
			return err
		}
	}

	session, err := resume(req)
	if err != nil {
		return err
	}

	switch phase {
	case phaseIPMI:
		err = session.ipmi(ctx, req)
	case phaseGet:
		err = session.page(ctx, req, req.Args.String(paramPath))
	case phaseUpload:
		err = session.upload(ctx, req)
	case phaseProgress:
		err = session.print(ctx, req, "/cgi/upgrade_process.cgi", "fwtype=0&_=")
	default:
		return session.flash(ctx, req)
	}

	if err != nil {
		return err
	}

	// Keep a renewed session cookie for the next phase.
	return session.save(req)
}

// prepare starts a fresh session, takes the firmware upload lock and saves the pages of the upload, with the
// token hidden, for the operator to read the fields the next phases send.
func prepare(ctx context.Context, req *action.Request) error {
	dir := stateDir(req)

	err := os.RemoveAll(dir)
	if err != nil {
		return fmt.Errorf("firmware state: %w", err)
	}

	session, err := newCGI(req)
	if err != nil {
		return err
	}

	err = session.login(ctx, req)
	if err != nil {
		return err
	}

	if session.token == "" {
		return fmt.Errorf("%w: no CSRF token in the top menu", errUnexpected)
	}

	err = session.save(req)
	if err != nil {
		return err
	}

	lock := req.Args.String(paramLock)
	if lock == "" {
		lock = defaultLock
	}

	response, err := session.post(ctx, "/cgi/ipmi.cgi", lock)
	if err != nil {
		return err
	}

	req.Printf("%s: lock: %s", req.Name, lockAnswer.FindString(newlines.ReplaceAllString(response.Text(), "")))

	for _, page := range []string{"topmenu_fw_update", "main_fw_upload"} {
		response, err = session.get(ctx, "/cgi/url_redirect.cgi?url_name="+page)
		if err != nil {
			return err
		}

		text := strings.ReplaceAll(response.Text(), session.token, "<CSRF>")

		err = os.WriteFile(filepath.Join(dir, page+".html"), []byte(text), 0o600)
		if err != nil {
			return fmt.Errorf("save %s: %w", page, err)
		}

		req.Printf("%s: %s saved in %s (%d lines)", req.Name, page, dir, strings.Count(text, "\n"))
	}

	return nil
}

func (c *cgi) print(ctx context.Context, req *action.Request, path, body string) error {
	response, err := c.post(ctx, path, body)
	if err != nil {
		return err
	}

	req.Printf("%s (HTTP %d)", strings.TrimRight(response.Text(), "\r\n"), response.Status)

	return nil
}

// page shows a whole page; the masker hides the session in it.
func (c *cgi) page(ctx context.Context, req *action.Request, path string) error {
	response, err := c.get(ctx, path)
	if err != nil {
		return err
	}

	_, err = req.Write(response.Body)

	return err
}

func (c *cgi) ipmi(ctx context.Context, req *action.Request) error {
	body := req.Args.String(paramOp)
	if !strings.Contains(body, "=") {
		body = "op=" + body
		if data := req.Args.String(paramData); data != "" {
			body += "&" + data
		}
	}

	return c.print(ctx, req, "/cgi/ipmi.cgi", body)
}

// upload sends the image with the CSRF_TOKEN field the web adds to its forms; without it, or with
// Expect: 100-continue (which Go never sends), the BMC answers 403 or 417.
func (c *cgi) upload(ctx context.Context, req *action.Request) error {
	image := req.Args.String(paramImage)

	info, err := os.Stat(image)
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		return fmt.Errorf("%w: %s is not a non-empty regular file", action.ErrArguments, image)
	}

	response, err := c.web.PostMultipart(ctx, "/cgi/oem_firmware_upload.cgi", []web.Part{
		{Name: req.Args.String(paramField), Value: "", Path: image, File: "", Data: nil},
		{Name: csrfField, Value: c.token, Path: "", File: "", Data: nil},
	}, c.options(uploadTimeout)...)
	if err != nil {
		return err
	}

	req.Printf("%s\nHTTP %d", strings.TrimRight(response.Text(), "\r\n"), response.Status)

	if !response.Success() {
		return fmt.Errorf("%w: upload answered HTTP %d", errUnexpected, response.Status)
	}

	return nil
}

// flash presses Upgrade keeping configuration, SDR and SSL, waits for the BMC to reboot and reads its
// firmware by Redfish. Old 3.7x firmware takes the same fields at oem_firmware_update.cgi.
func (c *cgi) flash(ctx context.Context, req *action.Request) error {
	path, body := "/cgi/op.cgi", "op=main_fwupdate&preserve_config=1&preserve_sdr=1&preserve_ssl=1"
	if req.Args.Bool(paramOldStyle) {
		path, body = "/cgi/oem_firmware_update.cgi", "preserve_config=1&preserve_sdr=1&preserve_ssl=1"
	}

	// Sent as the page does, unencoded.
	body += "&timeStamp=" + time.Now().UTC().Format(jsDate)

	response, err := c.post(ctx, path, body)
	if err != nil {
		return err
	}

	req.Printf("%s %s: flashing: HTTP %d %s", time.Now().Format(time.TimeOnly), req.Name, response.Status,
		brief(response.Text(), flashBrief))

	// A refused Upgrade flashes nothing and the BMC will not reboot; the session stays for another try.
	if !response.Success() {
		return fmt.Errorf("%w: Upgrade answered HTTP %d", errUnexpected, response.Status)
	}

	// The session dies with the reboot.
	err = os.Remove(filepath.Join(stateDir(req), "session.json"))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("firmware state: %w", err)
	}

	return waitReboot(ctx, req, downLimit, backLimit)
}

// waitReboot waits up to down for the BMC to leave the network and then for its web to answer again,
// within back of the start, and reports its firmware.
func waitReboot(ctx context.Context, req *action.Request, down, back time.Duration) error {
	start := time.Now()

	_, err := reach.Down(ctx, req.Address(), webPort, down)

	switch {
	case errors.Is(err, reach.ErrTimeout):
		req.Printf("%s %s: still on the network after %s", time.Now().Format(time.TimeOnly), req.Name, down)
	case err != nil:
		return err
	default:
		req.Printf("%s %s: off the network after %s", time.Now().Format(time.TimeOnly), req.Name,
			time.Since(start).Round(time.Second))
	}

	_, err = reach.Up(ctx, req.Address(), webPort, max(back-time.Since(start), 0))
	if err != nil {
		return fmt.Errorf("%s did not come back in %s: %w", req.Name, back, err)
	}

	req.Printf("%s %s: answers after %s", time.Now().Format(time.TimeOnly), req.Name,
		time.Since(start).Round(time.Second))

	return report(ctx, req)
}

// report reads the firmware by Redfish, which answers some time after the web.
func report(ctx context.Context, req *action.Request) error {
	client, err := newRedfish(req)
	if err != nil {
		return err
	}

	version := ""

	for attempt := range redfishTries {
		if attempt > 0 {
			err = sleep.For(ctx, redfishWait)
			if err != nil {
				return err
			}
		}

		version, err = client.firmware(ctx)
		if err == nil {
			break
		}
	}

	if err != nil {
		return fmt.Errorf("firmware version by Redfish: %w", err)
	}

	current, err := client.ethernet(ctx)
	if err != nil {
		return err
	}

	req.Printf("%s %s: firmware %s, %s", time.Now().Format(time.TimeOnly), req.Name, version, current)

	return nil
}
