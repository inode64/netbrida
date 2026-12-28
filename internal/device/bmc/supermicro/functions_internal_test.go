package supermicro

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/passwd"
	"github.com/inode64/netbrida/internal/device/reach"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/secret"
	"github.com/inode64/netbrida/internal/transport/snmpclient"
	"github.com/inode64/netbrida/internal/transport/web"
)

// Sanitized excerpts of the IPMI configuration page: firmware 01.74 posts op.cgi and follows a link, 3.78
// posts save_IPMI_config.cgi, opens the file with a form and has a CSRF_TOKEN field in the reload form.
const (
	linkPage = `<script>
            var url    = '/cgi/op.cgi';
            var pars   = 'op=main_saveipmi';
        function SaveIPMIConfig () {
            location.href = "/cgi/url_redirect.cgi?url_name=save_config.bin&url_type=file";
        }
                form.action = '/cgi/load_IPMI_preserve_config.cgi';
</script><form method="POST" action="" enctype="multipart/form-data">
<input type="file" name="form1" id="file_reload" style="width:220px;" /></form>`
	framePage = `<script>
			var url_name = 'save_config.bin';
			var url_type = 'file';
			show_page_in_frame(url_name, {url_type});
			var url = '/cgi/save_IPMI_config.cgi';
			var pars = 'time_stamp='+(new Date());
					form.action = '/cgi/load_IPMI_preserve_config.cgi';
</script><form method="POST" action="" enctype="multipart/form-data">
				<input type="hidden" name="CSRF_TOKEN" />
					<input type="file" name="form1" id="file_reload" style="width:220px;" /></form>`
	// unknownPage saves the configuration with a request netbrida does not know.
	unknownPage = `var url = '/cgi/op.cgi'; var pars = 'op=main_other';` +
		`location.href = "/cgi/url_redirect.cgi?url_name=save_config.bin&url_type=file";`
	stateArg = uniform.ParamState
)

func TestInterfaces(t *testing.T) {
	t.Parallel()

	fake, address, caFile := newFake(t)
	req, out := request(t, address, caFile, nil)

	output := finish(t, req, out, interfaces(t.Context(), req))
	if !strings.Contains(output, "1     up      1000M full  MAC 00:00:5e:00:53:01, IPv4 "+fake.address+" (Static)") {
		t.Fatalf("interfaces output = %q", output)
	}
}

func TestPortStatus(t *testing.T) {
	t.Parallel()

	disabled, enabled := false, true
	newPort := func(state *bool, link string, speed int) *port {
		current := new(port)
		current.InterfaceEnabled, current.LinkStatus, current.SpeedMbps = state, link, speed
		current.Status.State = "Enabled"

		return current
	}

	for _, test := range []struct {
		port *port
		want string
	}{
		{newPort(&disabled, "", 1000), uniform.StatusDisabled},
		{newPort(nil, "LinkUp", 0), uniform.StatusUp},
		{newPort(&enabled, "NoLink", 1000), uniform.StatusDown},
		{newPort(nil, "", 100), uniform.StatusUp},
		{newPort(nil, "", 0), uniform.StatusDown},
	} {
		got := test.port.status()
		if got != test.want {
			t.Errorf("status(%+v) = %s; want %s", test.port, got, test.want)
		}
	}

	half := newPort(nil, "", 100)
	half.FullDuplex = &disabled

	speed := half.uniform().Speed
	if speed != "100M half" {
		t.Errorf("speed = %q; want 100M half", speed)
	}
}

func TestUptime(t *testing.T) {
	t.Parallel()

	_, address, caFile := newFake(t)

	req, out := request(t, address, caFile, nil)

	output := finish(t, req, out, showUptime(t.Context(), req,
		func(context.Context, *action.Request) (string, error) { return "3 days, 00:14:24", nil }))
	if output != "name: bmc-old\nmodel: Supermicro SYS-TEST, BMC ASPEED\nfirmware: 01.74.11\n"+
		"uptime: 3 days, 00:14:24\n" {
		t.Fatalf("uptime output = %q", output)
	}

	// The test configuration has no community, so the uptime is missing and says why, without asking the BMC.
	req, out = request(t, address, caFile, nil)

	output = finish(t, req, out, uptime(t.Context(), req))
	if !strings.Contains(output, "firmware: 01.74.11\nuptime: not reported: "+action.ErrNoCommunity.Error()+"\n") {
		t.Fatalf("uptime without community output = %q", output)
	}
}

func TestUptimeText(t *testing.T) {
	t.Parallel()

	system := snmpclient.Variable{
		OID: strings.TrimPrefix(hrSystemUptime, "."), Type: snmpclient.TagTimeTicks,
		Value: "26006400",
	}
	agent := snmpclient.Variable{
		OID: strings.TrimPrefix(sysUpTime, "."), Type: snmpclient.TagTimeTicks,
		Value: "8640000",
	}

	for _, test := range []struct {
		want      string
		variables []snmpclient.Variable
	}{
		{"3 days, 00:14:24", []snmpclient.Variable{agent, system}},
		{"1 day, 00:00:00", []snmpclient.Variable{agent}},
	} {
		got, err := uptimeText(test.variables)
		if err != nil || got != test.want {
			t.Errorf("uptimeText(%v) = %q, %v; want %q", test.variables, got, err, test.want)
		}
	}

	bad := agent
	bad.Value = "soon"

	for _, variables := range [][]snmpclient.Variable{nil, {bad}} {
		_, err := uptimeText(variables)
		if !errors.Is(err, errUnexpected) {
			t.Errorf("uptimeText(%v) error = %v; want errUnexpected", variables, err)
		}
	}
}

// passwordRequest is a request whose configuration is a file, which the password function records into.
func passwordRequest(t *testing.T, address, caFile string) (*action.Request, string) {
	t.Helper()

	dir := t.TempDir()
	path := filepath.Join(dir, "netbrida.yaml")

	text := "global:\n  user: admin\n  password: " + testPassword + "\n  backups: " +
		filepath.Join(dir, "backups") + "\ndevices:\n  bmc1:\n    address: " + address +
		"\n    type: bmc\n    tls:\n      ca_file: " + caFile + "\n"

	err := os.WriteFile(path, []byte(text), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}

	next := filepath.Join(dir, "next")

	err = os.WriteFile(next, []byte("NewSecret456\n"), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	values := action.NewArgs()
	values.Set(passwd.ParamFile, next)

	var out strings.Builder

	return action.NewRequest(cfg, "bmc1", cfg.Devices["bmc1"], values, secret.NewMasker(&out)), next
}

func TestPasswordPatchesTheAccountAndRecordsIt(t *testing.T) {
	t.Parallel()

	fake, address, caFile := newFake(t)
	req, next := passwordRequest(t, address, caFile)

	err := password(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}

	if fake.password != "NewSecret456" || len(fake.changes) != 1 ||
		fake.changes[0] != `PATCH /redfish/v1/AccountService/Accounts/2 "acct2" {"Password":"NewSecret456"}` {
		t.Fatalf("password %q, changes %q", fake.password, fake.changes)
	}

	recorded, err := config.Load(req.Config.Path)
	if err != nil {
		t.Fatal(err)
	}

	entry, err := recorded.Device("bmc1")
	if err != nil || entry.Credentials.PasswordFile != next {
		t.Fatalf("recorded device %+v, %v", entry, err)
	}
}

// Redfish firmware quotes a value it refuses, and the start of the answer in the error may end in the middle of it.
func TestPasswordNeverShowsPartOfTheNewOneWhenRefused(t *testing.T) {
	t.Parallel()

	const next = "NewSecret456"

	quoted := `{"error":{"code":"Base.1.4.PropertyValueFormatError","message":"The value `
	quoted += strings.Repeat(" ", briefLength-len(quoted)-len(next)/2) + next + ` for Password is not accepted"}}`

	_, address, caFile := newFakeBehind(t, func(writer http.ResponseWriter, request *http.Request) bool {
		if request.Method != http.MethodPatch {
			return false
		}

		writer.WriteHeader(http.StatusBadRequest)
		write(writer, quoted)

		return true
	})
	req, _ := passwordRequest(t, address, caFile)

	err := req.Masker.Error(password(t.Context(), req))
	if !errors.Is(err, errBadRequest) || strings.Contains(err.Error(), next[:len(next)/2]) {
		t.Fatalf("password() error = %v; want errBadRequest without any part of the password", err)
	}
}

func TestPasswordChecksTheLengthAndRefusals(t *testing.T) {
	t.Parallel()

	fake, address, caFile := newFake(t)
	req, _ := request(t, address, caFile, nil)
	bmcDevice := &device{req: req}

	_, err := bmcDevice.Login(t.Context(), "Wrong456")
	if !bmcDevice.Refused(err) {
		t.Fatalf("Login(wrong password) error = %v; want a refusal", err)
	}

	session, err := bmcDevice.Login(t.Context(), testPassword)
	if err != nil {
		t.Fatal(err)
	}

	for _, next := range []string{"Short1", "ThisPasswordIsTooLong123"} {
		err = session.Change(t.Context(), "admin", testPassword, next)
		if !errors.Is(err, action.ErrArguments) {
			t.Fatalf("Change(%q) error = %v; want ErrArguments", next, err)
		}
	}

	err = session.Change(t.Context(), "nobody", testPassword, "NewSecret456")
	if !errors.Is(err, errUnexpected) || len(fake.changes) != 0 {
		t.Fatalf("Change(unknown user) error = %v, changes %q", err, fake.changes)
	}
}

func TestRebootResetsOnlyTheBMC(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		allowed, want string
	}{
		{"", "GracefulRestart"},
		{`["ForceRestart"]`, "ForceRestart"},
		{`["ForceRestart", "GracefulRestart"]`, "GracefulRestart"},
	} {
		fake, address, caFile := newFake(t)
		fake.resetTypes = test.allowed
		req, out := request(t, address, caFile, nil)
		waited := false

		output := finish(t, req, out, resetBMC(t.Context(), req, func(context.Context) error {
			waited = true

			return nil
		}))

		change := "POST " + resetPath + `  {"ResetType":"` + test.want + `"}`
		if !waited || !slices.Equal(fake.changes, []string{change}) ||
			!strings.Contains(output, "BMC reset requested ("+test.want+")") {
			t.Fatalf("allowed %s: changes %q, waited %t, output %q", test.allowed, fake.changes, waited, output)
		}
	}

	fake, address, caFile := newFake(t)
	fake.plainReset = true
	req, out := request(t, address, caFile, nil)

	output := finish(t, req, out, resetBMC(t.Context(), req, func(context.Context) error { return nil }))
	if !slices.Equal(fake.changes, []string{
		"POST " + resetPath + `  {"ResetType":"GracefulRestart"}`, "POST " + resetPath + "  {}",
	}) || !strings.Contains(output, "BMC reset requested (no ResetType)") {
		t.Fatalf("reset without ResetType: changes %q, output %q", fake.changes, output)
	}

	fake, address, caFile = newFake(t)
	fake.resetTypes = `["PowerCycle"]`
	req, _ = request(t, address, caFile, nil)

	err := resetBMC(t.Context(), req, func(context.Context) error { return nil })
	if !errors.Is(err, errUnsupported) || len(fake.changes) != 0 {
		t.Fatalf("PowerCycle only: error %v, changes %q", err, fake.changes)
	}
}

func TestSNMPShowsAndChangesTheProtocol(t *testing.T) {
	t.Parallel()

	fake, address, caFile := newFake(t)

	req, out := request(t, address, caFile, nil)

	output := finish(t, req, out, snmp(t.Context(), req))
	if output != "bmc1: SNMP disabled (UDP port 161)\n" || len(fake.changes) != 0 {
		t.Fatalf("show output = %q, changes %q", output, fake.changes)
	}

	req, out = request(t, address, caFile, map[string]any{stateArg: uniform.StateEnable})

	output = finish(t, req, out, snmp(t.Context(), req))
	if output != "bmc1: SNMP enabled (UDP port 161)\n" || !fake.snmp ||
		!slices.Equal(
			fake.changes,
			[]string{`PATCH ` + protocolPath + ` "np1" {"SNMP":{"Port":161,"ProtocolEnabled":true}}`},
		) {
		t.Fatalf("enable output = %q, changes %q", output, fake.changes)
	}

	// Already enabled: nothing to send.
	req, out = request(t, address, caFile, map[string]any{stateArg: uniform.StateEnable})
	finish(t, req, out, snmp(t.Context(), req))

	req, _ = request(t, address, caFile, map[string]any{stateArg: "toggle"})

	err := snmp(t.Context(), req)
	if !errors.Is(err, action.ErrArguments) || len(fake.changes) != 1 {
		t.Fatalf("snmp(toggle) error = %v, changes %q", err, fake.changes)
	}
}

func TestSNMPFallsBackToTheSupermicroResource(t *testing.T) {
	t.Parallel()

	fake, address, caFile := newFake(t)
	fake.snmp, fake.oemSNMP, fake.ignoreSNMP = true, true, true
	req, out := request(t, address, caFile, map[string]any{stateArg: uniform.StateDisable})

	output := finish(t, req, out, snmp(t.Context(), req))
	if output != "bmc1: SNMP disabled (UDP port 161)\n" || fake.snmp || !slices.Equal(fake.changes, []string{
		`PATCH ` + protocolPath + ` "np1" {"SNMP":{"Port":161,"ProtocolEnabled":false}}`,
		`PATCH ` + oemSNMPPath + ` "snmp1" {"SnmpEnabled":false}`,
	}) {
		t.Fatalf("disable output = %q, changes %q", output, fake.changes)
	}

	fake.noProtocolSNMP, fake.oemSNMP = true, false
	req, _ = request(t, address, caFile, map[string]any{stateArg: uniform.StateEnable})

	err := snmp(t.Context(), req)
	if !errors.Is(err, errUnsupported) {
		t.Fatalf("snmp without SNMP resources error = %v; want errUnsupported", err)
	}
}

func TestBackupSavesTheConfigurationFile(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		page, prepare, download string
	}{
		{linkPage, "POST /cgi/op.cgi op=main_saveipmi", "GET save_config.bin"},
		{framePage, "POST /cgi/save_IPMI_config.cgi time_stamp=", "POST save_config.bin"},
	} {
		fake, address, caFile := newFake(t)
		fake.savePage = test.page
		req, out := request(t, address, caFile, nil)

		output := finish(t, req, out, backup(t.Context(), req))

		files, err := filepath.Glob(filepath.Join(req.Backups(), "bmc1-*.bin"))
		if err != nil || len(files) != 1 {
			t.Fatalf("backups %v, %v", files, err)
		}

		data, err := os.ReadFile(files[0])
		if err != nil || string(data) != configData || len(fake.changes) != 2 ||
			!strings.HasPrefix(fake.changes[0], test.prepare) || fake.changes[1] != test.download ||
			fake.logouts != 1 || !strings.Contains(output, "IPMI configuration saved in "+files[0]+" (8 bytes)") {
			t.Fatalf("file %q, changes %q, logouts %d, output %q", data, fake.changes, fake.logouts, output)
		}

		if test.page == framePage && !strings.HasSuffix(fake.changes[0], " GMT+0000") {
			t.Fatalf("time stamp %q", fake.changes[0])
		}
	}
}

func TestBackupRefusesUnknownPagesAndAnswers(t *testing.T) {
	t.Parallel()

	fake, address, caFile := newFake(t)
	fake.savePage = unknownPage
	req, _ := request(t, address, caFile, nil)

	err := backup(t.Context(), req)
	if !errors.Is(err, errUnsupported) || len(fake.changes) != 0 || fake.logouts != 1 {
		t.Fatalf("unknown page: error %v, changes %q, logouts %d", err, fake.changes, fake.logouts)
	}

	for _, body := range []string{
		"<!DOCTYPE html><html>SessionTimeout</html>", "<!--<!DOCTYPE html>-->\r\n<html>login</html>", "",
	} {
		_, err = configFile(req, &web.Response{Header: nil, Location: "", Body: []byte(body), Status: 200})
		if !errors.Is(err, errUnexpected) {
			t.Fatalf("configFile(%q) error = %v; want errUnexpected", body, err)
		}
	}
}

// restoreRequest stores data as a backup of bmc1 and returns a restore request for it.
func restoreRequest(t *testing.T, address, caFile, name, data string) (*action.Request, *bytes.Buffer) {
	t.Helper()

	req, out := request(t, address, caFile, map[string]any{uniform.ParamFile: name})

	err := os.MkdirAll(req.Backups(), 0o700)
	if err == nil {
		err = os.WriteFile(filepath.Join(req.Backups(), name), []byte(data), 0o600)
	}

	if err != nil {
		t.Fatal(err)
	}

	return req, out
}

func TestRestoreSendsTheFileAndWaits(t *testing.T) {
	t.Parallel()

	const name = "bmc1-20261204-100000.bin"

	for _, test := range []struct {
		page, token string
	}{
		{linkPage, ""},
		{framePage, testCSRF},
	} {
		fake, address, caFile := newFake(t)
		fake.savePage = test.page
		req, out := restoreRequest(t, address, caFile, name, configData)
		waited := false

		output := finish(t, req, out, restoreConfig(t.Context(), req, func(context.Context) error {
			waited = true

			return nil
		}))

		if !waited || !slices.Equal(fake.reloaded, []string{name + ":" + configData + ":" + test.token}) ||
			fake.logouts != 0 || !strings.Contains(output, name+" taken; the BMC restarts") {
			t.Fatalf("reloaded %q, waited %t, logouts %d, output %q", fake.reloaded, waited, fake.logouts, output)
		}
	}
}

func TestARestoreCutShortLogsOut(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())

	fake, address, caFile := newFakeBehind(t, func(_ http.ResponseWriter, request *http.Request) bool {
		if request.URL.Query().Get("url_name") == "main_saveconf" {
			cancel()
		}

		return false
	})
	fake.savePage = linkPage

	req, _ := restoreRequest(t, address, caFile, "bmc1.bin", configData)

	err := restoreConfig(ctx, req, func(context.Context) error { return nil })

	fake.mu.Lock()
	defer fake.mu.Unlock()

	if !errors.Is(err, context.Canceled) || fake.logouts != 1 {
		t.Fatalf("a restore cut short = %v, %d logouts; want 1", err, fake.logouts)
	}
}

func TestRestoreRefusesBadFiles(t *testing.T) {
	t.Parallel()

	fake, address, caFile := newFake(t)
	fake.savePage = linkPage
	waited := false
	wait := func(context.Context) error {
		waited = true

		return nil
	}

	req, _ := restoreRequest(t, address, caFile, "bmc1.bin", "damaged")

	err := restoreConfig(t.Context(), req, wait)
	if !errors.Is(err, errUnexpected) || waited || fake.logouts != 1 {
		t.Fatalf("damaged file: error %v, waited %t, logouts %d", err, waited, fake.logouts)
	}

	for name, data := range map[string]string{
		"bmc1.cfg": configData,
		"big.bin":  strings.Repeat("x", configLimit+1),
		"page.bin": "<html>SessionTimeout</html>",
	} {
		req, _ = restoreRequest(t, address, caFile, name, data)

		err = restoreConfig(t.Context(), req, wait)
		if !errors.Is(err, action.ErrArguments) || len(fake.reloaded) != 1 {
			t.Fatalf("restore %s: error %v, reloaded %d files", name, err, len(fake.reloaded))
		}
	}

	fake.savePage = unknownPage
	req, _ = restoreRequest(t, address, caFile, "bmc1.bin", configData)

	err = restoreConfig(t.Context(), req, wait)
	if !errors.Is(err, errUnsupported) || waited {
		t.Fatalf("page without reload form: error %v", err)
	}
}

// The BMC answers the file with another page and does not restart: its session is still open.
func TestARestoreTheBMCIgnoresLogsOut(t *testing.T) {
	t.Parallel()

	fake, address, caFile := newFakeBehind(t, func(writer http.ResponseWriter, request *http.Request) bool {
		if request.URL.Path != configReload {
			return false
		}

		write(writer, "<html>upload again</html>")

		return true
	})
	fake.savePage = linkPage

	req, _ := restoreRequest(t, address, caFile, "bmc1.bin", configData)

	err := restoreConfig(t.Context(), req, func(context.Context) error {
		return fmt.Errorf("bmc1 %w", reach.ErrNotDown)
	})

	fake.mu.Lock()
	defer fake.mu.Unlock()

	if !errors.Is(err, reach.ErrNotDown) || fake.logouts != 1 {
		t.Fatalf("a restore the BMC ignored = %v, %d logouts; want 1", err, fake.logouts)
	}
}

// A page in place of the file shows no part of the token of the session, wherever the message cuts it.
func TestAPageInPlaceOfTheBackupHidesTheToken(t *testing.T) {
	t.Parallel()

	const (
		start  = "<html>"
		before = `<script>SmcCsrfInsert ("CSRF_TOKEN", "`
	)

	fake, address, caFile := newFakeBehind(t, func(writer http.ResponseWriter, request *http.Request) bool {
		if request.URL.Query().Get("url_name") != "save_config.bin" {
			return false
		}

		// The message ends three letters before the token does.
		padding := strings.Repeat("x", briefLength-len(start+before+testCSRF)+3)
		write(writer, start+padding+before+testCSRF+`");</script>`)

		return true
	})
	fake.savePage = linkPage

	req, _ := request(t, address, caFile, nil)

	err := backup(t.Context(), req)
	if err == nil {
		t.Fatal("backup saved a page")
	}

	if shown := req.Masker.Mask(err.Error()); strings.Contains(shown, testCSRF[:8]) {
		t.Fatalf("the error shows part of the token: %q", shown)
	}
}
