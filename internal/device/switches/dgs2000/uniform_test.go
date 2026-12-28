package dgs2000_test

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/device/switches"
	"github.com/inode64/netbrida/internal/device/switches/dgs2000"
	"github.com/inode64/netbrida/internal/device/switches/switchtest"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/transport/web"
)

const savedConfig = "#------\n#  DGS-2000-28 Gigabit Ethernet Switch Configuration\ncommand-start\nenable snmp\n"

// The answers follow the layout of firmware 1.02.004, with names replaced; numbers may come as text or not.
const (
	portDescriptions = `{"id":0,"error":{"code":0},"result":[` +
		`{"portDescMediumType":"1","portDescIndex":"1","portDescString":""},` +
		`{"portDescMediumType":"1","portDescIndex":"2","portDescString":"Uplink to core"},` +
		`{"portDescMediumType":"1","portDescIndex":"3","portDescString":"Spare"},` +
		`{"portDescMediumType":"1","portDescIndex":"25","portDescString":""},` +
		`{"portDescMediumType":"2","portDescIndex":"25","portDescString":"Fiber uplink"}]}`
	deviceInfo = `{"id":0,"error":{"code":0},"result":{"sysSwitchName":"core-2","sysDeviceType":"DGS-2000-28",` +
		`"sysFirmwareVersion":"1.02.004","sysBootVerion":"1.00.001","sysHardwareVersion":"A1"}}`
	systemClock = `{"id":0,"error":{"code":0},"result":{"sysUpTime":"409386844"}}`
	snmpEnabled = `{"id":0,"error":{"code":0},"result":{"sysSNMPGlobalState":"1","sysSNMPEngineID":"80:00"}}`
)

var errClosed = errors.New("connection closed")

// portControls is a portCtrlEntry answer; port 2 comes with numbers, the rest with text.
func portControls() string {
	rows := make([]string, 0, 7)
	rows = append(rows,
		`{"portCtrlIndex":"1","portCtrlMediumType":"1","portCtrlLinkStatus":"1","portCtrlAdminState":"1",`+
			`"portCtrlSpeed":"6"}`,
		`{"portCtrlIndex":2,"portCtrlMediumType":1,"portCtrlLinkStatus":2,"portCtrlAdminState":1,"portCtrlSpeed":6}`)

	// Index, medium, link, administrative state and speed: 3 is shut down, 4 set to speed Disabled.
	for _, port := range [][5]string{
		{"3", "1", "1", "2", "6"},
		{"4", "1", "1", "1", "7"},
		{"5", "1", "6", "1", "6"},
		{"25", "1", "1", "1", "6"},
		{"25", "2", "2", "1", "6"},
	} {
		rows = append(rows, fmt.Sprintf(`{"portCtrlIndex":"%s","portCtrlMediumType":"%s","portCtrlLinkStatus":"%s",`+
			`"portCtrlAdminState":"%s","portCtrlSpeed":"%s"}`, port[0], port[1], port[2], port[3], port[4]))
	}

	return `{"id":0,"error":{"code":0},"result":[` + strings.Join(rows, ",") + `]}`
}

const (
	copperMedium = "copper"
	portEntry    = "portCtrlEntry"
)

func TestPortsJoinControlsAndDescriptions(t *testing.T) {
	t.Parallel()

	got, err := dgs2000.Ports(portControls(), portDescriptions)
	if err != nil {
		t.Fatal(err)
	}

	want := []uniform.Port{
		{Connection: copperMedium, Name: "1", Status: uniform.StatusDown, Speed: "", Description: ""},
		{Connection: copperMedium, Name: "2", Status: uniform.StatusUp, Speed: "1000M", Description: "Uplink to core"},
		{Connection: copperMedium, Name: "3", Status: uniform.StatusDisabled, Speed: "", Description: "Spare"},
		{Connection: copperMedium, Name: "4", Status: uniform.StatusDisabled, Speed: "", Description: ""},
		{Connection: copperMedium, Name: "5", Status: uniform.StatusUp, Speed: "10M", Description: ""},
		{Connection: copperMedium, Name: "25(C)", Status: uniform.StatusDown, Speed: "", Description: ""},
		{Connection: "fiber", Name: "25(F)", Status: uniform.StatusUp, Speed: "1000M", Description: "Fiber uplink"},
	}

	if !slices.Equal(got, want) {
		t.Fatalf("Ports() = %q; want %q", got, want)
	}

	_, err = dgs2000.Ports(`{"error":{"code":-1,"message":"CallService failed."}}`, portDescriptions)
	if !errors.Is(err, switches.ErrUnexpected) || !strings.Contains(err.Error(), "CallService failed.") {
		t.Fatalf("Ports() of a refused read = %v; want ErrUnexpected with the error", err)
	}

	_, err = dgs2000.Ports(portControls(), `{"error":{"code":-32600}}`)
	if !errors.Is(err, switches.ErrUnexpected) {
		t.Fatalf("Ports() without the descriptions = %v; want ErrUnexpected", err)
	}
}

func TestSystemCountsHundredths(t *testing.T) {
	t.Parallel()

	got, err := dgs2000.System(deviceInfo, systemClock)
	if err != nil {
		t.Fatal(err)
	}

	// 4093868 s are 47 days, 9 h, 11 min and 8 s.
	want := uniform.System{
		Name: "core-2", Model: "DGS-2000-28", Serial: "", Firmware: "1.02.004", Uptime: "47d 9h 11m 8s",
	}
	if got != want {
		t.Fatalf("System() = %+v; want %+v", got, want)
	}

	_, err = dgs2000.System(deviceInfo, `{"error":{"code":-1}}`)
	if !errors.Is(err, switches.ErrUnexpected) {
		t.Fatalf("System() without sysUpTime = %v; want ErrUnexpected", err)
	}
}

func TestSNMPStateReadsTheGlobalState(t *testing.T) {
	t.Parallel()

	for answer, want := range map[string]string{
		snmpEnabled: "enabled", `{"result":{"sysSNMPGlobalState":2}}`: "disabled",
	} {
		got, err := dgs2000.SNMPState(answer)
		if err != nil || got != want {
			t.Fatalf("SNMPState(%s) = %q, %v; want %s", answer, got, err, want)
		}
	}

	_, err := dgs2000.SNMPState(`{"result":{"sysSNMPGlobalState":"3"}}`)
	if !errors.Is(err, switches.ErrUnexpected) {
		t.Fatalf("SNMPState(3) = %v; want ErrUnexpected", err)
	}
}

func TestPortCommandsQuoteEachMedium(t *testing.T) {
	t.Parallel()

	got, err := dgs2000.PortCommands([]string{"5|Uplink to core", "25(F)|Fiber uplink", "25(c)|", "26 | Spare ?"})
	if err != nil {
		t.Fatal(err)
	}

	want := []string{
		`config ports 5 description "Uplink to core"`, `config ports 25 medium_type fiber description "Fiber uplink"`,
		`config ports 25 description ""`, `config ports 26 description "Spare ?"`, "logout",
	}

	if !slices.Equal(got, want) {
		t.Fatalf("PortCommands() = %q; want %q", got, want)
	}

	for _, bad := range [][]string{nil, {"eth1|x"}, {"25(X)|x"}, {`5|say "hi"`}, {"5|año"}} {
		_, err := dgs2000.PortCommands(bad)
		if !errors.Is(err, action.ErrArguments) {
			t.Fatalf("PortCommands(%q) error = %v; want ErrArguments", bad, err)
		}
	}
}

func TestAcceptedNeedsASuccessPerCommand(t *testing.T) {
	t.Parallel()

	two := "DGS-2000-28:5#config ports 5 description \"x\"\nCommand: config ports 5 description \"x\"\n\nSuccess.\n" +
		"DGS-2000-28:5#config ports 6 description \"\"\nCommand: config ports 6 description \"\"\n\nSuccess.\n"

	err := dgs2000.Accepted(two, 2, errClosed)
	if err != nil {
		t.Fatalf("Accepted() = %v; the transcript decides", err)
	}

	err = dgs2000.Accepted(two, 3, nil)
	if !errors.Is(err, switches.ErrUnexpected) {
		t.Fatalf("Accepted() with a missing Success = %v; want ErrUnexpected", err)
	}

	err = dgs2000.Accepted(two+"DGS-2000-28:5#enable snmpx\nAvailable commands:\n", 2, errClosed)
	if !errors.Is(err, errClosed) {
		t.Fatalf("Accepted() with a refused command = %v; want the console error too", err)
	}

	// The console repeats each command, description included: only its answers count.
	words := "DGS-2000-28:5#config ports 5 description \"Failover\"\nCommand: config ports 5 description " +
		"\"Failover\"\n\nSuccess.\nDGS-2000-28:5#config ports 6 description \"Mirror\"\nCommand: config ports " +
		"6 description \"Mirror\"\n\nSuccess.\n"

	err = dgs2000.Accepted(words, 2, nil)
	if err != nil {
		t.Fatalf("Accepted() with descriptions that read as failures = %v", err)
	}

	err = dgs2000.Accepted("DGS-2000-28:5#config ports 5 description \"Success\"\nCommand: config ports 5 "+
		"description \"Success\"\n", 1, nil)
	if !errors.Is(err, switches.ErrUnexpected) {
		t.Fatalf("Accepted() with a description but no answer = %v; want ErrUnexpected", err)
	}
}

func TestReadFunctionsUseCommonGet(t *testing.T) {
	t.Parallel()

	device := newFake(t)
	device.templates = map[string]string{
		portEntry: portControls(), "portDescriptionEntry": portDescriptions, "sysDevInfo": deviceInfo,
		"system": systemClock, "companySNMP": snmpEnabled,
	}
	host := device.start(t)

	for name, want := range map[string]string{
		uniform.Interfaces: "25(F) up 1000M fiber - - - - - Fiber uplink",
		uniform.Uptime:     "uptime: 47d 9h 11m 8s",
		uniform.SNMP:       "sw1: SNMP enabled",
	} {
		req, out := switchtest.Request(t, switches.DGS2000, host, t.TempDir(), action.NewArgs())

		err := switchtest.Run(t, dgs2000.Specs(), req, name)
		if err != nil || !strings.Contains(strings.Join(strings.Fields(out.String()), " "), want) {
			t.Fatalf("%s = %v, output %q; want %q", name, err, out, want)
		}
	}

	device.mu.Lock()
	defer device.mu.Unlock()

	if len(device.posts) != 0 || device.logouts != 3 {
		t.Fatalf("reads posted %v and logged out %d times; want no posts and three logouts", device.posts,
			device.logouts)
	}
}

var savedPath = regexp.MustCompile(`-> (\S+)`)

func TestBackupAndRestoreTheNextBootConfiguration(t *testing.T) {
	t.Parallel()

	device := newFake(t)
	host := device.start(t)
	backups := t.TempDir()

	req, out := switchtest.Request(t, switches.DGS2000, host, backups, action.NewArgs())

	err := switchtest.Run(t, dgs2000.Specs(), req, uniform.Backup)
	if err != nil {
		t.Fatalf("backup error = %v; output %s", err, out)
	}

	found := savedPath.FindStringSubmatch(out.String())
	if len(found) < 2 || filepath.Dir(found[1]) != backups || !strings.Contains(out.String(), "configuration 2") {
		t.Fatalf("backup output = %q; want configuration 2 in %s", out, backups)
	}

	args := action.NewArgs()
	args.Set(uniform.ParamFile, filepath.Base(found[1]))
	req, out = switchtest.Request(t, switches.DGS2000, host, backups, args)

	err = switchtest.Run(t, dgs2000.Specs(), req, uniform.Restore)
	if err != nil {
		t.Fatalf("restore error = %v; output %s", err, out)
	}

	device.checkFiles(t, filepath.Base(found[1]))

	if !strings.Contains(out.String(), "loaded into configuration 2") {
		t.Fatalf("restore output = %q", out)
	}
}

// checkFiles verifies a backup and a restore of configuration 2 that the switch did not name as selected.
func (f *fake) checkFiles(t *testing.T, name string) {
	t.Helper()

	f.mu.Lock()
	defer f.mu.Unlock()

	for index, post := range f.posts {
		if post["FuncName"] != "cfgInfoConfig" || post["cfgOperConfigId"] != "2" || post["cfgSave"] != nil {
			t.Fatalf("post %d = %v; want the selection of configuration 2 as text", index, post)
		}
	}

	if len(f.posts) != 2 || !slices.Equal(f.queries, []string{"Gambit=" + gambit}) || f.logouts != 2 {
		t.Fatalf("posts %v, downloads %q, logouts %d", f.posts, f.queries, f.logouts)
	}

	if string(f.upload.data) != savedConfig || f.upload.fields["transmethod"] != "1" || f.upload.name != name {
		t.Fatalf("restore sent %q as %q with %v", f.upload.data, f.upload.name, f.upload.fields)
	}
}

func loginSession(t *testing.T, host string) *dgs2000.Session {
	t.Helper()

	session, err := dgs2000.Family().Login(t.Context(), web.New(host), "admin", "Secret123")
	if err != nil {
		t.Fatal(err)
	}

	browser, isDGS := session.(*dgs2000.Session)
	if !isDGS {
		t.Fatalf("Login() = %T", session)
	}

	return browser
}

func TestBackupSkipsTheSelectionAndRestoreReportsFailure(t *testing.T) {
	t.Parallel()

	device := newFake(t)
	device.templates["sysCfgGlobal"] = `{"result":{"cfgNextBootConfigId":"2","cfgOperConfigId":"2"}}`
	device.restoreStatus = "2"
	host := device.start(t)
	session := loginSession(t, host)

	configID, data, err := session.Backup(t.Context())
	if err != nil || configID != "2" || string(data) != savedConfig {
		t.Fatalf("Backup() = %s, %q, %v", configID, data, err)
	}

	_, err = session.Restore(t.Context(), "/backups/sw1.cfg", data)
	if err == nil || !errors.Is(err, switches.ErrUnexpected) || !strings.Contains(err.Error(), "Restore Failure") {
		t.Fatalf("Restore() = %v; want the failure the switch reports", err)
	}

	device.mu.Lock()
	defer device.mu.Unlock()

	// Only the restore selects: the switch already operated on configuration 2.
	if len(device.posts) != 1 || device.upload.name != "sw1.cfg" {
		t.Fatalf("posts %v, upload %q", device.posts, device.upload.name)
	}
}

func TestSNMPResultSavesAndChecksTheState(t *testing.T) {
	t.Parallel()

	device := newFake(t)
	device.templates["companySNMP"] = snmpEnabled
	host := device.start(t)
	session := loginSession(t, host)
	req, out := switchtest.Request(t, switches.DGS2000, host, t.TempDir(), action.NewArgs())

	err := session.SNMPResult(t.Context(), req, uniform.StateEnable)
	if err != nil {
		t.Fatalf("SNMPResult(enable) = %v", err)
	}

	err = session.SNMPResult(t.Context(), req, uniform.StateDisable)
	if !errors.Is(err, switches.ErrUnexpected) {
		t.Fatalf("SNMPResult(disable) with the agent enabled = %v; want ErrUnexpected", err)
	}

	err = req.Masker.Flush()
	if err != nil {
		t.Fatal(err)
	}

	if strings.Count(out.String(), "configuration saved") != 2 || !strings.Contains(out.String(), "SNMP enabled") {
		t.Fatalf("output = %q", out)
	}

	device.mu.Lock()
	defer device.mu.Unlock()

	if len(device.posts) != 2 || device.posts[0]["cfgSave"] != float64(1) {
		t.Fatalf("posts = %v; want two saves", device.posts)
	}
}

func TestRebootSendsTheRestartForm(t *testing.T) {
	t.Parallel()

	device := newFake(t)
	host := device.start(t)

	answer, err := loginSession(t, host).Reboot(t.Context())
	if err != nil || !strings.Contains(answer, `"code":0`) {
		t.Fatalf("Reboot() = %q, %v", answer, err)
	}

	device.mu.Lock()
	defer device.mu.Unlock()

	if len(device.posts) != 1 || device.posts[0]["FuncName"] != "restart" || device.posts[0]["sysRestart"] != "2" {
		t.Fatalf("reboot posts = %v; want the restart form with sysRestart 2 as text", device.posts)
	}
}

func TestRestoreRefusesAWebPage(t *testing.T) {
	t.Parallel()

	device := newFake(t)
	req, out := switchtest.Request(t, switches.DGS2000, device.start(t), t.TempDir(), action.NewArgs())

	err := switchtest.RestoreAWebPage(t, dgs2000.Specs(), req)
	if !errors.Is(err, action.ErrArguments) || len(device.upload.data) != 0 {
		t.Fatalf("restore of a web page = %v, sent %q; output %s", err, device.upload.data, out)
	}
}

func TestRPCGetShowsTheWholeAnswer(t *testing.T) {
	t.Parallel()

	device := newFake(t)
	device.templates[portEntry] = portControls()
	args := action.NewArgs()
	args.Set("templates", []string{portEntry})
	req, out := switchtest.Request(t, switches.DGS2000, device.start(t), t.TempDir(), args)

	err := errors.Join(switchtest.Run(t, dgs2000.Specs(), req, "rpc-get"), req.Masker.Flush())
	if err != nil || !strings.Contains(out.String(), `"portCtrlIndex":"25"`) {
		t.Fatalf("rpc-get = %v; it shows %d of %d bytes:\n%s", err, out.Len(), len(portControls()), out)
	}
}

// The switch saves what the console took, and the refusal is still told.
func TestSummerTimeTheSwitchRefusesIsAnError(t *testing.T) {
	t.Parallel()

	target, err := url.Parse("http://" + newFake(t).start(t))
	if err != nil {
		t.Fatal(err)
	}

	proxy := new(httputil.ReverseProxy)
	proxy.Rewrite = func(request *httputil.ProxyRequest) { request.SetURL(target) }

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		body, readErr := io.ReadAll(request.Body)
		if readErr != nil {
			t.Error(readErr)
		}

		request.Body = io.NopCloser(bytes.NewReader(body))

		if bytes.Contains(body, []byte("Sntp_cfg")) {
			_, _ = io.WriteString(writer, //nolint:errcheck // Test server.
				`{"id":0,"error":{"code":-1,"message":"SNMP Error Wrong Value"}}`)

			return
		}

		proxy.ServeHTTP(writer, request)
	}))
	t.Cleanup(server.Close)

	req, out := switchtest.Request(t, switches.DGS2000, strings.TrimPrefix(server.URL, "http://"), t.TempDir(),
		action.NewArgs())

	err = dgs2000.SummerTime(t.Context(), req)
	if err == nil || !errors.Is(err, switches.ErrUnexpected) || !strings.Contains(err.Error(), "Wrong Value") {
		t.Fatalf("a refused summer time = %v; output:\n%s", err, out)
	}
}

func TestTimeTellsTheCommandsTheConsoleRefused(t *testing.T) {
	t.Parallel()

	const transcript = "DGS-2000-28:5#enable sntp\nCommand: enable sntp\n\nSuccess.\n"

	for output, want := range map[string]error{
		transcript: nil,
		// The console asks for the login again and again: it took no command.
		"UserName:admin\nPassWord:****\n\nUserName:enable sntp\nPassWord:****\n": switches.ErrUnexpected,
		transcript + "DGS-2000-28:5#config sntp\nAvailable commands:\n":          switches.ErrUnexpected,
		transcript + "DGS-2000-28:5#config sntp\nNext possible completions:\n":   switches.ErrUnexpected,
		transcript + "DGS-2000-28:5#config snmp system_name Error-3\nSuccess.\n": nil,
	} {
		err := dgs2000.Refused(output, nil)
		if !errors.Is(err, want) {
			t.Errorf("console error %v; want %v for\n%s", err, want, output)
		}
	}
}

// With its session ended the switch answers rpc.js with 401: that is no empty answer.
func TestRPCGetOfAnEndedSessionIsAnError(t *testing.T) {
	t.Parallel()

	target, err := url.Parse("http://" + newFake(t).start(t))
	if err != nil {
		t.Fatal(err)
	}

	proxy := new(httputil.ReverseProxy)
	proxy.Rewrite = func(request *httputil.ProxyRequest) { request.SetURL(target) }

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if strings.HasSuffix(request.URL.Path, "/rpc.js") {
			writer.WriteHeader(http.StatusUnauthorized)

			return
		}

		proxy.ServeHTTP(writer, request)
	}))
	t.Cleanup(server.Close)

	args := action.NewArgs()
	args.Set("templates", []string{portEntry})
	req, out := switchtest.Request(t, switches.DGS2000, strings.TrimPrefix(server.URL, "http://"), t.TempDir(), args)

	err = switchtest.Run(t, dgs2000.Specs(), req, "rpc-get")
	if err == nil || !errors.Is(err, switches.ErrUnexpected) || !strings.Contains(err.Error(), "HTTP 401") {
		t.Fatalf("rpc-get = %v; want the status\n%s", err, out)
	}
}
