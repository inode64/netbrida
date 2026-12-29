package swos

import (
	"context"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/backups"
	"github.com/inode64/netbrida/internal/device/switches"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/sleep"
	"github.com/inode64/netbrida/internal/transport/web"
)

const (
	upgradePath  = "/upgrade"
	primaryPath  = "/pboot"
	rebootPath   = "/reboot"
	rebootPoll   = 3 * time.Second
	flashTimeout = 2 * time.Minute
)

var stable = regexp.MustCompile(`^2\.(0|[1-9]\d{0,2})$`)

type release struct {
	model, version, file string
	data                 []byte
}

func load(req *action.Request) (release, error) {
	image := req.Args.String(switches.ParamImage)

	target := release{
		model:   req.Args.String("hardware"),
		version: req.Args.String(switches.ParamVersion),
		file:    filepath.Base(image),
		data:    nil,
	}
	if (target.model != cssPoE && target.model != cssFiber) || !stable.MatchString(target.version) ||
		target.file != "swos-css106-"+target.version+".bin" {
		return target, fmt.Errorf(
			"%w: require hardware %s or %s, version 2.N and image swos-css106-2.N.bin",
			action.ErrArguments,
			cssPoE,
			cssFiber,
		)
	}

	files, err := backups.Open(req)
	if err != nil {
		return target, err
	}

	target.data, err = files.Read(image)

	var sum []byte
	if err == nil {
		sum, err = files.Read(image + ".sha256")
	}

	err = errors.Join(err, files.Close())
	if err != nil {
		return target, err
	}

	fields := strings.Fields(string(sum))
	if len(target.data) == 0 || switches.WebPage(target.data) || len(fields) != 2 || fields[1] != target.file ||
		fields[0] != fmt.Sprintf("%x", sha256.Sum256(target.data)) {
		return target, fmt.Errorf("%w: invalid SwOS image or SHA-256 file", action.ErrArguments)
	}

	return target, nil
}

func firmware(ctx context.Context, req *action.Request) error {
	target, err := load(req)
	if err != nil {
		return err
	}

	conn, err := open(req)
	if err != nil {
		return err
	}

	before, err := conn.system(ctx)
	if err != nil {
		return err
	}

	if target.model != before.Model || !stable.MatchString(before.Firmware) {
		return fmt.Errorf("%w: found %s SwOS %s", switches.ErrMismatch, before.Model, before.Firmware)
	}

	from, err := strconv.Atoi(strings.TrimPrefix(before.Firmware, "2."))
	if err != nil {
		return switches.ErrUnexpected
	}

	to, err := strconv.Atoi(strings.TrimPrefix(target.version, "2."))
	if err != nil {
		return action.ErrArguments
	}

	if to <= from {
		return fmt.Errorf("%w: version must be newer than %s", action.ErrArguments, before.Firmware)
	}

	req.Printf("%s: %s SwOS %s -> %s", req.Name, before.Model, before.Firmware, target.version)

	err = conn.saveBackup(ctx, req)
	if err != nil {
		return err
	}

	return conn.install(ctx, req, &target, before)
}

func (c *client) install(ctx context.Context, req *action.Request, target *release, before uniform.System) error {
	req.Statusf("%s: loading primary firmware", req.Name)

	err := c.post(ctx, primaryPath, nil)
	if err != nil {
		return fmt.Errorf("SwOS primary firmware not confirmed: %w", err)
	}

	req.Statusf("%s: uploading %s", req.Name, target.file)

	err = c.post(ctx, upgradePath, target)
	if err != nil {
		return fmt.Errorf("SwOS upload not confirmed, inspect the switch before retrying: %w", err)
	}

	req.Statusf("%s: rebooting and checking the running version", req.Name)

	rebootErr := c.post(ctx, rebootPath, nil)
	if errors.Is(rebootErr, switches.ErrUnexpected) || errors.Is(rebootErr, switches.ErrLogin) {
		return rebootErr
	}
	// The reboot can close the socket before its response reaches us.
	err = c.verify(ctx, before, target.version)
	if err != nil {
		return fmt.Errorf("SwOS upgrade not verified: %w", errors.Join(rebootErr, err))
	}

	req.Printf("%s: verified %s running SwOS %s", req.Name, before.Model, target.version)

	return nil
}

func (c *client) post(ctx context.Context, path string, target *release) error {
	challenge, err := c.web.Get(ctx, systemPath)
	if err != nil {
		return err
	}

	if challenge.Status != http.StatusUnauthorized {
		return fmt.Errorf("%w: expected a Digest challenge", switches.ErrUnexpected)
	}

	auth, err := web.DigestPost(challenge.Header, path, c.user, c.password)
	if err != nil {
		return err
	}

	var resp *web.Response
	if target == nil {
		resp, err = c.web.Do(ctx, http.MethodPost, path, "text/plain", []byte("*"), auth)
	} else {
		parts := []web.Part{web.FileData("blob", target.file, target.data)}
		resp, err = c.web.PostMultipart(ctx, path, parts, auth, web.Timeout(flashTimeout))
	}

	if err != nil {
		return err
	}

	if resp.Status == http.StatusUnauthorized {
		return switches.ErrLogin
	}

	if resp.Status != http.StatusOK {
		return fmt.Errorf("%w: %s HTTP %d", switches.ErrUnexpected, path, resp.Status)
	}

	return nil
}

// A short SwOS reboot can finish between two TCP probes. Verify the running
// firmware and the serial instead of treating an open port as success.
func (c *client) verify(ctx context.Context, before uniform.System, version string) error {
	ctx, cancel := context.WithTimeout(ctx, switches.RebootUp)
	defer cancel()

	for {
		after, err := c.system(ctx)
		if errors.Is(err, switches.ErrLogin) || errors.Is(err, switches.ErrMismatch) {
			return err
		}

		if err == nil {
			if after.Serial != before.Serial || after.Model != before.Model {
				return switches.ErrMismatch
			}

			switch after.Firmware {
			case version:
				return nil
			case before.Firmware: // The previous image may still be serving requests.
			default:
				return fmt.Errorf("%w: running SwOS %s", switches.ErrUnexpected, after.Firmware)
			}
		}

		err = sleep.For(ctx, rebootPoll)
		if err != nil {
			return fmt.Errorf("waiting for SwOS %s: %w", version, err)
		}
	}
}
