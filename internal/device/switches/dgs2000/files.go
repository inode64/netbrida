package dgs2000

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"path/filepath"
	"regexp"
	"time"

	"github.com/inode64/netbrida/internal/device/switches"
	"github.com/inode64/netbrida/internal/sleep"
	"github.com/inode64/netbrida/internal/transport/web"
)

const (
	transferTimeout = 120 * time.Second
	rebootTimeout   = 30 * time.Second
	// restoreChecks bounds the wait for the restore, checked once a second as the web does.
	restoreChecks = 90
	// Values of ConfigOperStatus in fw_cfg_status_data.js; 3 and 4 are in progress.
	operationDone   = "1"
	operationFailed = "2"
)

var (
	configStatus = regexp.MustCompile(`ConfigOperStatus['"]?\s*[:=]\s*['"]?(\d+)`)
	webPage      = regexp.MustCompile(`(?i)<html|<!doctype`)
)

// Backup is Backup by HTTP of the configuration the switch boots next: it selects that configuration with
// cfgInfoConfig, when it is not the selected one, and downloads its file with the gambit in the query, as the
// page does. It returns the configuration id and the file.
func (s *Session) Backup(ctx context.Context) (string, []byte, error) {
	global, err := s.Read(ctx, "sysCfgGlobal")
	if err != nil {
		return "", nil, err
	}

	configID, err := nextBootConfig(global)
	if err != nil {
		return "", nil, err
	}

	file := configFile(configID)
	if file == "" {
		return "", nil, fmt.Errorf("%w: no backup file for configuration %s", switches.ErrUnexpected, configID)
	}

	// Selecting is a write: skip it when the switch already operates on that configuration.
	selected, err := globalValue(global, "cfgOperConfigId")
	if err != nil || selected != configID {
		err = s.selectConfig(ctx, configID)
		if err != nil {
			return "", nil, err
		}
	}

	response, err := s.web.Get(ctx, "/"+file, web.Query(web.Values("Gambit", s.gambit)),
		web.Referer(s.web.URL("/iss/config_backup.html")), web.Timeout(transferTimeout))
	if err != nil {
		return "", nil, err
	}

	if response.Status != http.StatusOK || len(response.Body) == 0 ||
		webPage.Match(response.Body[:min(len(response.Body), briefLength)]) {
		return "", nil, fmt.Errorf("%w: the backup answers HTTP %d %s", switches.ErrUnexpected, response.Status,
			switches.Brief(response.Text(), briefLength))
	}

	return configID, response.Body, nil
}

// Restore is Restore by HTTP into the configuration the switch boots next: cfgInfoConfig selects it and the
// multipart formconfigbakcup posted to config_backup.html carries the file; then, as the page, it waits for
// ConfigOperStatus of fw_cfg_status_data.js to turn 1 (done) or 2 (failed). It returns the configuration id.
func (s *Session) Restore(ctx context.Context, name string, data []byte) (string, error) {
	global, err := s.Read(ctx, "sysCfgGlobal")
	if err != nil {
		return "", err
	}

	configID, err := nextBootConfig(global)
	if err != nil {
		return "", err
	}

	err = s.selectConfig(ctx, configID)
	if err != nil {
		return "", err
	}

	fields := web.Values("Gambit", s.gambit, "transmethod", "1")

	response, err := s.web.PostMultipart(ctx, "/iss/config_backup.html",
		append(fields.Parts(), web.FileData("restorebrowse", filepath.Base(name), data)),
		web.Referer(s.web.URL("/iss/config_backup.html")), web.Timeout(transferTimeout))
	if err != nil {
		return "", err
	}

	if !response.Success() {
		return "", fmt.Errorf("%w: the restore answers HTTP %d %s", switches.ErrUnexpected, response.Status,
			switches.Brief(response.Text(), briefLength))
	}

	return configID, s.waitRestore(ctx)
}

// Reboot is the Reboot of Reboot System: the restart form with sysRestart 2, sent as the page sends it, an
// object and not a list. An answer with an error code is ErrUnexpected; other errors may be the connection
// the switch drops as it goes down.
func (s *Session) Reboot(ctx context.Context) (string, error) {
	answer, err := s.rpc(ctx, rpcCall{
		Params: map[string]any{"sysRestart": "2", funcName: "restart"}, Method: "BatchPost", ID: 0,
	}, web.Timeout(rebootTimeout))
	if err != nil {
		return "", err
	}

	if !rpcCode.MatchString(answer) {
		return "", fmt.Errorf("%w: the reboot answers %s", switches.ErrUnexpected, outcome(answer))
	}

	return answer, nil
}

// selectConfig is httpOperIdSet of the page: cfgInfoConfig with the configuration id as text.
func (s *Session) selectConfig(ctx context.Context, configID string) error {
	answer, err := s.Post(ctx, []any{map[string]any{"cfgOperConfigId": configID, funcName: "cfgInfoConfig"}})
	if err != nil {
		return err
	}

	if !rpcCode.MatchString(answer) {
		return fmt.Errorf("%w: selecting configuration %s answers %s", switches.ErrUnexpected, configID,
			outcome(answer))
	}

	return nil
}

func (s *Session) waitRestore(ctx context.Context) error {
	for range restoreChecks {
		err := sleep.For(ctx, savePoll)
		if err != nil {
			return err
		}

		response, err := s.web.Get(ctx, "/iss/specific/fw_cfg_status_data.js",
			web.Header("Authorization", "Bearer "+s.gambit))
		if err != nil {
			return err
		}

		switch found := configStatus.FindStringSubmatch(response.Text()); {
		case found == nil:
		case found[1] == operationDone:
			return nil
		case found[1] == operationFailed:
			return fmt.Errorf("%w: the switch reports Configuration File Restore Failure", switches.ErrUnexpected)
		}
	}

	return fmt.Errorf("%w: the switch does not confirm the restore", switches.ErrUnexpected)
}

// configFile is the file Backup by HTTP downloads for a configuration id, as CfgName of the page names it.
func configFile(configID string) string {
	switch configID {
	case "1":
		return "csr.conf"
	case "2":
		return "csr1.conf"
	default:
		return ""
	}
}

// globalValue reads field from the sysCfgGlobal answer, a number or a string.
func globalValue(answer, field string) (string, error) {
	var reply struct {
		Result map[string]value `json:"result"`
	}

	err := json.Unmarshal([]byte(answer), &reply)

	found := reply.Result[field]
	if err != nil || found == "" {
		return "", fmt.Errorf("%w: no %s in sysCfgGlobal", switches.ErrUnexpected, field)
	}

	return string(found), nil
}
