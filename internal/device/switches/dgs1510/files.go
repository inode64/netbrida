package dgs1510

import (
	"context"
	"fmt"
	"net/http"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"time"

	"github.com/inode64/netbrida/internal/device/switches"
	"github.com/inode64/netbrida/internal/transport/web"
)

const (
	transferTimeout = 120 * time.Second
	rebootTimeout   = 30 * time.Second
	copyPage        = "/www/iss/369_copyfile.html"
	// configFile and startupConfig are the file and option types of 369_copyfile.html for the startup
	// configuration.
	configFile    = "2"
	startupConfig = "2"
)

var (
	masterID      = regexp.MustCompile(`master_id\s*=\s*\[\s*['"]?(\d+)`)
	rebootStatus  = regexp.MustCompile(`current_status\s*=\s*\[\s*['"]?(-?\d+)`)
	rebootMessage = regexp.MustCompile(`errMsg\s*=\s*\[\s*['"]([^'"]*)`)
	webPage       = regexp.MustCompile(`(?i)<html|<!doctype`)
)

// Backup is Configuration Backup to HTTP of the startup configuration: the hidden form of 369_copyfile.html
// posted to BinFile/config.cfg, which answers the file.
func (s *Session) Backup(ctx context.Context) ([]byte, error) {
	unit, err := s.masterUnit(ctx)
	if err != nil {
		return nil, err
	}

	response, err := s.web.Post(ctx, "/BinFile/config.cfg", web.Values(
		"hidunit_id", unit, "hidfile_type", configFile, "hidoption_type", startupConfig, "hidsrc_file", "",
		"hidfile_name", "startup-config.cfg",
	),
		web.Referer(s.web.URL(copyPage+"?4,2,2")), web.Timeout(transferTimeout))
	if err != nil {
		return nil, err
	}

	if response.Status != http.StatusOK || len(response.Body) == 0 ||
		webPage.Match(response.Body[:min(len(response.Body), briefLength)]) {
		return nil, fmt.Errorf("%w: the backup answers HTTP %d %s", switches.ErrUnexpected, response.Status,
			switches.Brief(response.Text(), briefLength))
	}

	return response.Body, nil
}

// Restore is Configuration Restore from HTTP into the startup configuration: the multipart Form_Copyfile of
// 369_copyfile.html posted to form/HTTP_Copyfile_Apply. It returns the notice the web shows afterwards.
func (s *Session) Restore(ctx context.Context, name string, data []byte) (string, error) {
	unit, err := s.masterUnit(ctx)
	if err != nil {
		return "", err
	}

	// The fields the form sends when HTTP and the startup-config destination are chosen, in its order.
	before := web.Values(
		"hiddest_unitid", unit, "hiddest_filetype", configFile, "hiddest_optiontype", startupConfig,
		"hidreplace_option", "0", "radaddr_type", "0", "txtipv6_addr", "", "txtdns_addr", "", "txtvrf_name", "",
	)
	after := web.Values("txtsrc_file", "", "chkdest_startupcfg", startupConfig)

	response, err := s.web.PostMultipart(ctx, "/form/HTTP_Copyfile_Apply",
		slices.Concat(before.Parts(), []web.Part{web.FileData("http_src_file", filepath.Base(name), data)},
			after.Parts()),
		web.Referer(s.web.URL(copyPage+"?4,1,2")), web.Timeout(transferTimeout))
	if err != nil {
		return "", err
	}

	err = s.outcome(ctx, response)
	if err != nil {
		return "", err
	}

	return s.notice(ctx), nil
}

// Reboot is what Reboot System does with "save the settings" No: its progress page asks
// DataStore/369_reboot.js with save_flag 0, which reboots and answers current_status, as the page reads it:
// 1, 2 and 6 are failures, reported as ErrUnexpected. Other errors may be the connection the switch drops as
// it goes down.
func (s *Session) Reboot(ctx context.Context) (string, error) {
	response, err := s.web.Get(ctx, "/DataStore/369_reboot.js", web.Query(web.Values("save_flag", "0")),
		web.Referer(s.web.URL("/www/iss/369_reboot_process_bar.html?save_flag=0%20"+s.id)),
		web.Timeout(rebootTimeout))
	if err != nil {
		return "", err
	}

	text := response.Text()
	if response.Status != http.StatusOK {
		return "", fmt.Errorf("%w: the reboot answers HTTP %d %s", switches.ErrUnexpected, response.Status,
			switches.Brief(text, briefLength))
	}

	if found := rebootStatus.FindStringSubmatch(text); found != nil {
		status, _ := strconv.Atoi(found[1]) //nolint:errcheck // The expression only matches numbers.
		if status == 1 || status == 2 || status == 6 {
			message := rebootMessage.FindStringSubmatch(text)
			if message == nil {
				message = []string{"", "no message"}
			}

			return "", fmt.Errorf("%w: the reboot answers status %d: %s", switches.ErrUnexpected, status,
				message[1])
		}
	}

	return fmt.Sprintf("HTTP %d %s", response.Status, switches.Brief(text, briefLength)), nil
}

// masterUnit is the unit the copy forms name, master_id of DataStore/369_stacking_info.js.
func (s *Session) masterUnit(ctx context.Context) (string, error) {
	response, err := s.web.Get(ctx, "/DataStore/369_stacking_info.js", web.Referer(s.web.URL(copyPage)))
	if err != nil {
		return "", err
	}

	found := masterID.FindStringSubmatch(response.Text())
	if found == nil {
		return "", fmt.Errorf("%w: no master_id in DataStore/369_stacking_info.js", switches.ErrUnexpected)
	}

	return found[1], nil
}
