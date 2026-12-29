// Package swos manages MikroTik CSS106 switches. SwOS authenticates each request
// with Digest and has no login session or separate save operation.
package swos

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"net/http"
	"strconv"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/switches"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/transport/web"
)

const (
	systemPath = "/sys.b"
	backupPath = "/backup.swb"
	cssPoE     = "CSS106-1G-4P-1S"
	cssFiber   = "CSS106-5G-1S"
)

// Specs excludes session-based switch functions, including arbitrary web requests.
func Specs() []*action.Spec {
	families := []string{switches.SwOS}

	return []*action.Spec{
		uniform.CheckSpec(config.KindSwitch, families, " SwOS: read system information with HTTP Digest.", check),
		uniform.UptimeSpec(config.KindSwitch, families, "", uptime),
		uniform.BackupSpec(config.KindSwitch, families, " SwOS: save the .swb file for the web restore page.", backup),
		switches.FirmwareSpec(switches.SwOS, firmware),
	}
}

type client struct {
	web            *web.Session
	user, password string
}

func open(req *action.Request) (*client, error) {
	password, err := req.Password()
	if err != nil {
		return nil, err
	}

	session, err := web.NewWithTLS(req.Address(), req.Device.TLS.CAFile, req.Device.TLS.SkipVerify)
	if err != nil {
		return nil, err
	}

	return &client{web: session, user: req.User(), password: password}, nil
}

func (c *client) get(ctx context.Context, path string) ([]byte, error) {
	resp, err := c.web.Get(ctx, path, web.Digest(c.user, c.password))
	if err != nil {
		return nil, err
	}

	if resp.Status == http.StatusUnauthorized {
		return nil, switches.ErrLogin
	}

	if resp.Status != http.StatusOK {
		return nil, fmt.Errorf("%w: %s HTTP %d", switches.ErrUnexpected, path, resp.Status)
	}

	return resp.Body, nil
}

func (c *client) system(ctx context.Context) (uniform.System, error) {
	data, err := c.get(ctx, systemPath)
	if err != nil {
		return uniform.System{}, err
	}

	return parseSystem(string(data))
}

// SwOS encodes text as quoted hexadecimal bytes and uptime in hundredths of a second.
func parseSystem(body string) (uniform.System, error) {
	var info uniform.System
	if !strings.HasPrefix(body, "{") || !strings.HasSuffix(body, "}") {
		return info, switches.ErrUnexpected
	}

	values := map[string]string{}

	for part := range strings.SplitSeq(body[1:len(body)-1], ",") {
		key, raw, ok := strings.Cut(part, ":")
		if !ok || key == "" || raw == "" || values[key] != "" {
			return info, switches.ErrUnexpected
		}

		values[key] = raw
	}

	info.Model = decode(values["brd"])
	info.Firmware = decode(values["ver"])
	info.Serial = decode(values["sid"])

	info.Name = decode(values["id"])
	if info.Model != cssPoE && info.Model != cssFiber {
		return info, switches.ErrMismatch
	}

	if info.Firmware == "" || info.Serial == "" {
		return info, switches.ErrUnexpected
	}

	const ticks = 100

	count, err := strconv.ParseUint(strings.TrimPrefix(values["upt"], "0x"), 16, 32)
	if err != nil {
		return info, switches.ErrUnexpected
	}

	info.Uptime = uniform.Duration(int64(count / ticks))

	return info, nil
}

func decode(raw string) string {
	if len(raw) < 2 || raw[0] != '\'' || raw[len(raw)-1] != '\'' {
		return ""
	}

	data, err := hex.DecodeString(raw[1 : len(raw)-1])
	if err != nil || !utf8.Valid(data) || bytes.IndexFunc(data, unicode.IsControl) >= 0 {
		return ""
	}

	return string(data)
}

func check(ctx context.Context, req *action.Request) error {
	return uniform.CheckLogin(ctx, req, uniform.ViaWeb, func(ctx context.Context) error {
		conn, err := open(req)
		if err != nil {
			return err
		}

		_, err = conn.system(ctx)

		return err
	})
}

func uptime(ctx context.Context, req *action.Request) error {
	conn, err := open(req)
	if err != nil {
		return err
	}

	info, err := conn.system(ctx)
	if err != nil {
		return err
	}

	uniform.PrintSystem(req, info)

	return nil
}

func backup(ctx context.Context, req *action.Request) error {
	conn, err := open(req)
	if err != nil {
		return err
	}

	_, err = conn.system(ctx)
	if err != nil {
		return err
	}

	return conn.saveBackup(ctx, req)
}

func (c *client) saveBackup(ctx context.Context, req *action.Request) error {
	data, err := c.get(ctx, backupPath)
	if err != nil {
		return err
	}

	if !bytes.Contains(data, []byte("link.b:{")) || !bytes.Contains(data, []byte("sys.b:{")) ||
		!bytes.HasSuffix(data, []byte("}")) || bytes.Count(data, []byte("{")) != bytes.Count(data, []byte("}")) ||
		switches.WebPage(data) {
		return fmt.Errorf("%w: incomplete SwOS backup", switches.ErrUnexpected)
	}

	path, err := uniform.SaveBackup(req, ".swb", data)
	if err != nil {
		return err
	}

	req.Printf("%s: backup in %s (%d bytes)", req.Name, path, len(data))

	return nil
}
