package tplinknew

import (
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net"
	"path/filepath"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/device/reach"
	"github.com/inode64/netbrida/internal/device/switches"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/transport/web"
)

const (
	// downLimit bounds the wait for a switch to leave the network after a reboot request.
	downLimit = 3 * time.Minute
	// upLimit bounds the wait for it to answer again.
	upLimit       = 10 * time.Minute
	rebootTimeout = 30 * time.Second
	uploadTimeout = 120 * time.Second
	httpPort      = "80"
	httpsPort     = "443"
	// allUnits is the unit the web preselects for backup, restore and reboot: the whole stack, or the
	// switch alone.
	allUnits     = "0"
	configSuffix = ".cfg"
	answerLength = 400
)

// backup downloads the startup configuration as the Export button does, after the check the web makes
// that one exists.
func backup(ctx context.Context, req *action.Request) error {
	return with(ctx, req, func(session *Session) error {
		response, err := session.Post(ctx, "/data/sysConfigIsExists.json", []byte(readModel))
		if err != nil {
			return err
		}

		var check struct {
			Data map[string]json.RawMessage `json:"data"`
		}

		_ = json.Unmarshal(response.Body, &check) //nolint:errcheck // A bad answer reads as no configuration.

		if exist := rawText(check.Data["exist"]); exist != "1" && exist != jsonTrue {
			return fmt.Errorf("%w: the switch says it has no startup configuration to back up: %s",
				switches.ErrUnexpected, switches.Brief(response.Text(), briefLength))
		}

		response, err = session.web.Get(ctx, "/data/sysConfigBackup.cfg", web.Query(web.Values(
			"operation", "write", "unit_id", allUnits, "_tid_", session.tid, "usrLvl", session.level,
		)),
			web.Timeout(saveTimeout))
		if err != nil {
			return err
		}

		text := strings.TrimSpace(response.Text())
		if text == "" || strings.HasPrefix(text, "{") || strings.Contains(strings.ToLower(text), "<html") {
			return fmt.Errorf("%w: the download is not a configuration: %s", switches.ErrUnexpected,
				switches.Brief(text, briefLength))
		}

		path, err := uniform.SaveBackup(req, configSuffix, response.Body)
		if err != nil {
			return err
		}

		req.Printf("%s: backup in %s (%d bytes)", req.Name, path, len(response.Body))

		return nil
	})
}

// restore uploads the file as the Import button does with "Reboot the switch to validate the configuration"
// ticked: without the reboot the file only waits in the startup configuration, where the next save would
// overwrite it. It then waits for the switch to come back.
func restore(ctx context.Context, req *action.Request) error {
	name := filepath.Base(req.Args.String(uniform.ParamFile))
	if !strings.HasSuffix(name, configSuffix) {
		return fmt.Errorf("%w: the switch takes only .cfg files, as backup saves them", action.ErrArguments)
	}

	data, err := uniform.ReadRestore(req)
	if err != nil {
		return err
	}

	conn, err := switches.Open(ctx, req, Family())
	if err != nil {
		return err
	}

	session, isNew := conn.Session.(*Session)
	if !isNew {
		_ = conn.Close(ctx) //nolint:errcheck // The session type is the error to report.

		return fmt.Errorf("%w: not a TP-Link session", switches.ErrUnexpected)
	}

	err = session.upload(ctx, req, name, data)
	if err != nil {
		_ = conn.Close(ctx) //nolint:errcheck // The upload error is the one to report.

		return err
	}

	// The session ends with the reboot.
	return reach.Bounce(ctx, req, session.webPort(), downLimit, upLimit)
}

func (s *Session) upload(ctx context.Context, req *action.Request, name string, data []byte) error {
	// The web adds usrLvl and then _tid_ to upload addresses.
	path := "/data/sysConfigRestore.json?restore=1&unit_id=" + allUnits + "&usrLvl=" + s.level + "&_tid_=" + s.tid

	req.Printf("%s: uploading %s (%d bytes, %s)", req.Name, name, len(data), time.Now().Format(time.TimeOnly))

	response, err := s.web.PostMultipart(ctx, path, []web.Part{web.FileData("file_name", name, data)},
		web.Timeout(uploadTimeout))
	if err != nil {
		return err
	}

	if !success.Match(response.Body) {
		return fmt.Errorf("%w: the restore answers %s", switches.ErrUnexpected,
			switches.Brief(response.Text(), briefLength))
	}

	req.Printf("%s: restored; the switch reboots to apply it (%s)", req.Name, time.Now().Format(time.TimeOnly))

	return nil
}

// reboot submits the reboot form as the web does after loading it, with "Save the current configuration
// before reboot" unticked, and waits for the switch to come back.
func reboot(ctx context.Context, req *action.Request) error {
	conn, err := switches.Open(ctx, req, Family())
	if err != nil {
		return err
	}

	session, isNew := conn.Session.(*Session)
	if !isNew {
		_ = conn.Close(ctx) //nolint:errcheck // The session type is the error to report.

		return fmt.Errorf("%w: not a TP-Link session", switches.ErrUnexpected)
	}

	err = session.reboot(ctx, req)
	if err != nil {
		_ = conn.Close(ctx) //nolint:errcheck // The reboot error is the one to report.

		return err
	}

	return reach.Bounce(ctx, req, session.webPort(), downLimit, upLimit)
}

func (s *Session) reboot(ctx context.Context, req *action.Request) error {
	response, err := s.Post(ctx, "/data/sysReboot.json", []byte(readModel))
	if err != nil {
		return err
	}

	var loaded struct {
		Data map[string]json.RawMessage `json:"data"`
	}

	err = json.Unmarshal(response.Body, &loaded)
	if err != nil || !success.Match(response.Body) {
		return fmt.Errorf("%w: the reboot form answers %s; nothing sent", switches.ErrUnexpected,
			switches.Brief(response.Text(), briefLength))
	}

	form := map[string]json.RawMessage{"unit_id": json.RawMessage(allUnits), "enable": json.RawMessage("0")}
	maps.Copy(form, loaded.Data)

	form["enable"] = unticked(form["enable"])
	form["operation"] = json.RawMessage(`"write"`)

	body, err := json.Marshal(form)
	if err != nil {
		return fmt.Errorf("reboot request: %w", err)
	}

	response, err = s.Post(ctx, "/data/sysReboot.json", body, web.Timeout(rebootTimeout))
	if err != nil {
		// The switch may close the connection as it goes down; waiting tells.
		req.Printf("%s: reboot (%s): %v", req.Name, time.Now().Format(time.TimeOnly), err)

		return nil
	}

	if !success.Match(response.Body) {
		return fmt.Errorf("%w: the reboot answers %s", switches.ErrUnexpected,
			switches.Brief(response.Text(), answerLength))
	}

	req.Printf("%s: rebooting without saving (%s)", req.Name, time.Now().Format(time.TimeOnly))

	return nil
}

// unticked is a checkbox value turned off, of the type the switch loaded it with.
func unticked(value json.RawMessage) json.RawMessage {
	switch strings.TrimSpace(string(value)) {
	case jsonTrue, "false":
		return json.RawMessage("false")
	case `"1"`, `"0"`:
		return json.RawMessage(`"0"`)
	default:
		return json.RawMessage("0")
	}
}

func (s *Session) webPort() string {
	if s.web.HTTPS() {
		return httpsPort
	}

	return httpPort
}

// Endpoint returns the host of address and the port its web answers on: the one address names, else port.
func Endpoint(address, port string) (string, string) {
	host, named, err := net.SplitHostPort(address)
	if err != nil {
		return address, port
	}

	return host, named
}
