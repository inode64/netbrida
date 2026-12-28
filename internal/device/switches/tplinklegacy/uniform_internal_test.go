package tplinklegacy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/device/switches"
	"github.com/inode64/netbrida/internal/device/switches/switchtest"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/secret"
	"github.com/inode64/netbrida/internal/transport/web"
)

const (
	saveRequest = "/userRpm/ConfigsaveFileRpm.htm"
	applied     = "submit=Apply"
	uploadLimit = 1 << 20
)

// testPage is a page of testdata, the pages of a TL-SG3210 of 2015 and a T2600G of 2017 with the names
// and addresses replaced; on error it is the error, which no test takes for a page.
func testPage(name string) string {
	data, err := os.ReadFile(filepath.Join("testdata", name)) //nolint:gosec // The tests name files of testdata.
	if err != nil {
		return err.Error()
	}

	return string(data)
}

// applyClock keeps what a request to the time or summer time page applies, as fixed text, so the pages echo
// nothing of the request; the caller holds the lock.
func (f *fakeSwitch) applyClock(query url.Values) {
	if query.Has("txt_ntp_1") {
		f.zone = map[bool]string{true: "100", false: "-1"}[query.Get("slct_time_zone") == "100"]
		f.ntp = map[bool]string{true: switchtest.Server, false: otherServer}[query.Get("txt_ntp_1") == switchtest.Server]
		f.interval = map[bool]string{true: "1", false: "-1"}[query.Get("txt_ntp_rate") == "1"]
	}

	if query.Get("t_submit") == applyButton {
		european := query.Get("sl_dst_status") == "1" && query.Get("dstmode") == "1" &&
			query.Get("dst_pre_mode") == "3"
		f.summer = map[bool]string{true: "1,1,3", false: "-1,-1,-1"}[european]
	}
}

// settingPages are the time, summer time and community pages as the switch holds them; the caller holds the
// lock.
func (f *fakeSwitch) settingPages() map[string]string {
	if f.rows {
		// As the T2600G writes them: year first, the zone after the weekday and a comma before the bracket.
		return map[string]string{
			timePage: "<script>var timeMode=1;var dateTimeInfo = [2026,\n12,\n6,\n18,\n10,\n37,\n0,\n" + f.zone +
				",\n\"" + f.ntp + "\",\n\"" + f.ntp + "\",\n" + f.interval + ",\n]</script>",
			summerPage: "<script>var dstCfgInfo = [\n" + strings.ReplaceAll(f.summer, ",", ",\n") +
				",\n60,\n5,\n0,\n]</script>",
		}
	}

	return map[string]string{
		communityPage: f.communityPage(),
		timePage: `<input name="txt_ntp_1"><select name="slct_time_zone"></select><script>var sIndex=1;` +
			"var dateTimeInfo = new Array(\r\n12,\r\n6,\r\n2026,\r\n18,\r\n10,\r\n37,\r\n" + f.zone +
			",\r\n\"" + f.ntp + "\",\r\n\"" + f.ntp + "\",\r\n" + f.interval + ",\r\n0,0,0 );</script>",
		summerPage: "<script>var dstCfgInfo = new Array(\r\n" + strings.ReplaceAll(f.summer, ",", ",\r\n") +
			",\r\n60,\r\n0,0 );</script><select name=\"sl_dst_status\"></select>" +
			`<input name="dst_pre_mode" type="checkbox" id="check3" value="3">` +
			`<span class="NORMAL" id="t_dst_pre_mode3">Europe</span>`,
	}
}

// applyCommunity adds testCommunity as the Create button of the community page asks; the caller holds the
// lock.
func (f *fakeSwitch) applyCommunity(query url.Values) {
	if query.Get("button") == "Add" && query.Get("txt_comname") == testCommunity && query.Get("comView") == "0" {
		f.communities = append(f.communities, map[bool]string{
			true: `"` + testCommunity + `", 1, "viewDefault"`, false: `"` + testCommunity + `", 2, "viewDefault"`,
		}[query.Get("comRight") == "1"])
	}
}

// communityPage is the community page with f.communities; the caller holds the lock.
func (f *fakeSwitch) communityPage() string {
	return "<script>var bcListInfo = new Array(\r\n" + strings.Join(f.communities, ",\r\n") + ",\r\n0,0 );" +
		"\r\nvar bcInfo = new Array(\r\n3," + strconv.Itoa(len(f.communities)) + ",\r\n0,0);</script>" +
		`<INPUT id="txt_comName" class="TEXT_ENABLE" name="txt_comName" type="text" value="">` +
		`<select name="slt_right" id="slt_right"><option value="1" id = "t_slt_read_only">read-only</option>` +
		`<option value="2" id = "t_slt_read_write">read-write</option></select>`
}

// uniformPage answers the pages of the uniform functions; the caller holds the lock.
func (f *fakeSwitch) uniformPage(writer http.ResponseWriter, request *http.Request) string {
	query := request.URL.Query()

	switch request.URL.Path {
	case infoPage:
		if f.rows {
			return testPage("system-info-t2600g.htm")
		}

		return testPage("system-info.htm")
	case portPage:
		if query.Get("submit") != applyButton {
			return f.portPage()
		}

		for index := range f.descriptions {
			if query.Get(fmt.Sprintf("chk_%d", index+1)) == "1" {
				f.descriptions[index] = query.Get("t_port_name")
				f.portStates[index] = query.Get("state")
			}
		}

		return "-1&0,0&"
	case snmpPage:
		if query.Get("button") == "stateSubmit" {
			f.snmp = query.Get("snmpState")
		}

		return "var gSNMPv3GloConfInfo = new Array(\r\n\"800000000300005e005301\",\"800000000300005e005301\",\"\"," +
			f.snmp + ",\r\n0,0 );"
	case timePage, summerPage, communityPage:
		f.applyClock(query)
		f.applyCommunity(query)

		return f.settingPages()[request.URL.Path]
	case restorePage:
		return testPage("restore.htm")
	case restoreAction:
		f.recordUpload(request)

		return `<script>var nextLocation = new Array("ConfFileTempRpm.htm", 0,0);</script>`
	case configPage, unitBackupPage, unitConfig:
		f.answerBackup(writer, request)

		return ""
	case "/userRpm/" + restoreNext:
		return "<script>\r\nvar result = 0;\r\nlocation.href = \"SystemInfoRpm.htm\";\r\n</script>"
	default:
		return ""
	}
}

// unitConfig is the file of the unit that the backup page of the T2600G lists.
const unitConfig = "/userRpm/Config_2.cfg"

// answerBackup answers the pages of the backup; those of the units are of the T2600G alone.
func (f *fakeSwitch) answerBackup(writer http.ResponseWriter, request *http.Request) {
	query, page := request.URL.Query(), errorPage

	switch {
	case request.URL.Path == configPage:
		writer.WriteHeader(f.configStatus)

		page = f.config
	case f.rows && request.URL.Path == unitBackupPage:
		page = "<script language=JavaScript><!--\nvar tip=-1;\nvar unit = [\n2];\n--></script>"
	case f.rows && query.Get("unit") == "2" && query.Get(tidField) == testTID:
		page = testConfig
	}

	_, _ = writer.Write([]byte(page)) //nolint:errcheck // Test server.
}

// portPage lists the descriptions in rows of 6: the third port is disabled and the fourth in a LAG.
func (f *fakeSwitch) portPage() string {
	rows := make([]string, 0, len(f.descriptions))

	for index, description := range f.descriptions {
		state, lag := 2, 0
		if index == 2 {
			state = 1
		}

		if index == 3 {
			lag = 1
		}

		stateText := strconv.Itoa(state)
		if value, found := f.portStates[index]; found {
			stateText = value
		}

		rows = append(rows, fmt.Sprintf("%q,%s,6,1,1,%d", description, stateText, lag))
	}

	return "<script>\r\nvar bcInfo = new Array(6,3,1,0,0,0 );\r\nvar bcListInfo = new Array(" +
		strings.Join(rows, ",") + ",0,0 );\r\n</script>"
}

func (f *fakeSwitch) recordUpload(request *http.Request) {
	upload := map[string]string{"_query": request.URL.RawQuery}

	reader, err := request.MultipartReader()

	for err == nil {
		var part *multipart.Part

		part, err = reader.NextPart()
		if err != nil {
			break
		}

		content, _ := io.ReadAll(io.LimitReader(part, uploadLimit)) //nolint:errcheck // Test server.
		if part.FileName() != "" {
			upload["filename"], upload["content"] = part.FileName(), string(content)
		} else {
			upload[part.FormName()] = string(content)
		}
	}

	if !errors.Is(err, io.EOF) {
		upload["error"] = err.Error()
	}

	f.uploads = append(f.uploads, upload)
}

func (f *fakeSwitch) state() ([]string, string, []map[string]string) {
	f.mu.Lock()
	defer f.mu.Unlock()

	return slices.Clone(f.descriptions), f.snmp, slices.Clone(f.uploads)
}

func TestUptimeReadsBothSystemPages(t *testing.T) {
	t.Parallel()

	_, address := newFakeSwitch(t, flatUsers)
	req, out := switchtest.Request(t, switches.TPLinkLegacy, address, t.TempDir(), action.NewArgs())

	err := switchtest.Run(t, Specs(), req, uniform.Uptime)
	if err != nil {
		t.Fatal(err)
	}

	for _, want := range []string{
		"name: SW-OLD\n", "model: TL-SG3210 2.0\n", "firmware: 1.9.11 Build 20150714 Rel.61832(s)\n",
		"uptime: 5 day - 23 hour - 5 min - 24 sec\n",
	} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("uptime output %q lacks %q", out, want)
		}
	}

	system, err := systemOf(switches.OneLine(testPage("system-info-t2600g.htm")))
	if err != nil || system != (uniform.System{
		Name: "SW-ROWS", Model: "T2600G-28TS 2.0", Serial: "", Firmware: "2.0.0 Build 20170928 Rel.34921(s)",
		Uptime: "43 day - 13 hour - 55 min - 58 sec",
	}) {
		t.Fatalf("T2600G system = %+v, %v", system, err)
	}

	_, err = systemOf("<html>login</html>")
	if !errors.Is(err, switches.ErrUnexpected) {
		t.Fatalf("system of another page error = %v; want ErrUnexpected", err)
	}
}

func TestInterfacesJoinLinkAndPortSettings(t *testing.T) {
	t.Parallel()

	fake, address := newFakeSwitch(t, flatUsers)
	req, out := switchtest.Request(t, switches.TPLinkLegacy, address, t.TempDir(), action.NewArgs())

	err := switchtest.Run(t, Specs(), req, uniform.Interfaces)
	if err != nil {
		t.Fatal(err)
	}

	for _, want := range []string{
		`(?m)^1 +up +1000M Full(?: +-){6} +Uplink$`, `(?m)^2 +down(?: +-){8}$`,
		`(?m)^3 +disabled(?: +-){8}$`, `(?m)^4 +up +100M Full(?: +-){6} +Old trunk$`,
	} {
		if !regexp.MustCompile(want).MatchString(out.String()) {
			t.Fatalf("interfaces output %q does not match %s", out, want)
		}
	}

	if fake.isLoggedIn() {
		t.Fatal("interfaces left the session open")
	}
}

// The web of the switch takes a parenthesis in a description, where the arrays of its pages end in one.
func TestInterfacesReadADescriptionWithAParenthesis(t *testing.T) {
	t.Parallel()

	fake, address := newFakeSwitch(t, flatUsers)
	fake.descriptions[0] = "Room (north)"

	req, out := switchtest.Request(t, switches.TPLinkLegacy, address, t.TempDir(), action.NewArgs())

	err := switchtest.Run(t, Specs(), req, uniform.Interfaces)
	if err != nil {
		t.Fatal(err)
	}

	if !regexp.MustCompile(`(?m)^1 +up +1000M Full(?: +-){6} +Room \(north\)$`).MatchString(out.String()) {
		t.Fatalf("interfaces output = %q", out)
	}
}

func TestCommunityAccessReadsOneWithAParenthesis(t *testing.T) {
	t.Parallel()

	page := `var bcListInfo = new Array("a(b)c", 2, "viewDefault", "reader", 1, "viewDefault", 0,0 );` +
		"var bcInfo = new Array(3,2, 0,0);"

	access, err := communityAccess(page, "reader")
	if err != nil || access != "1" {
		t.Fatalf("communityAccess() = %q, %v; want read-only", access, err)
	}
}

func TestPortLabelsNameComboRows(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		want   string
		layout []int
	}{
		{layout: []int{6, 8, 2, 0}, want: "1 2 3 4 5 6 7 8 9 10"},
		{layout: []int{6, 16, 2, 1}, want: "1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 15F 16F"},
		{layout: []int{6, 2, 4, 1}, want: "1 2 3 4 3T 4T"},
	} {
		if got := strings.Join(portLabels(test.layout), " "); got != test.want {
			t.Fatalf("labels of %v = %q; want %q", test.layout, got, test.want)
		}
	}
}

func TestPortsSetDescriptionsLikeThePageAndSave(t *testing.T) {
	t.Parallel()

	fake, address := newFakeSwitch(t, flatUsers)

	args := action.NewArgs()
	args.Set("descriptions", []string{"2|Printer room", "1|"})
	req, out := switchtest.Request(t, switches.TPLinkLegacy, address, t.TempDir(), args)

	err := switchtest.Run(t, Specs(), req, "ports")
	if err != nil {
		t.Fatalf("ports error = %v; output %s", err, out)
	}

	queries := fake.query(portPage)
	for _, want := range []string{
		"txt_ipaddr=&state=2&spd=6&flowctrl=1&chk_2=1&submit=Apply&_tid_=" + testTID + "&t_port_name=Printer%20room",
		"txt_ipaddr=&state=2&spd=6&flowctrl=1&chk_1=1&submit=Apply&_tid_=" + testTID + "&t_port_name=",
	} {
		if !slices.Contains(queries, want) {
			t.Fatalf("port queries %q lack %q", queries, want)
		}
	}

	descriptions, _, _ := fake.state()
	if descriptions[0] != "" || descriptions[1] != "Printer room" {
		t.Fatalf("descriptions = %q", descriptions)
	}

	text := out.String()
	if !strings.Contains(text, `sw1: 2: "Printer room"`) || !strings.Contains(text, `sw1: 1: ""`) ||
		len(fake.query(saveRequest)) != 1 {
		t.Fatalf("ports output = %q, saves %q", text, fake.query(saveRequest))
	}
}

func TestPortsRefuseBadLinesBeforeTouching(t *testing.T) {
	t.Parallel()

	for _, entry := range []string{"4|LAG member", "9|No such port", "1|bad#char", "1|seventeen chars!", "1"} {
		fake, address := newFakeSwitch(t, flatUsers)

		args := action.NewArgs()
		args.Set("descriptions", []string{entry})
		req, _ := switchtest.Request(t, switches.TPLinkLegacy, address, t.TempDir(), args)

		err := switchtest.Run(t, Specs(), req, "ports")
		if !errors.Is(err, action.ErrArguments) {
			t.Fatalf("ports %q error = %v; want ErrArguments", entry, err)
		}

		for _, query := range fake.query(portPage) {
			if strings.Contains(query, applied) {
				t.Fatalf("ports %q applied %q", entry, query)
			}
		}

		if len(fake.query(saveRequest)) != 0 {
			t.Fatalf("ports %q saved", entry)
		}
	}
}

func TestSNMPChangesTheAgentOnlyWhenNeededAndSaves(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		state, want, shown string
		saves              int
	}{
		{state: "", want: "1", shown: "enabled", saves: 0},
		{state: uniform.StateEnable, want: "1", shown: "enabled", saves: 0},
		{state: uniform.StateDisable, want: "0", shown: "disabled", saves: 1},
	} {
		fake, address := newFakeSwitch(t, flatUsers)

		args := action.NewArgs()
		args.Set(uniform.ParamState, test.state)
		req, out := switchtest.Request(t, switches.TPLinkLegacy, address, t.TempDir(), args)

		err := switchtest.Run(t, Specs(), req, uniform.SNMP)
		if err != nil {
			t.Fatalf("snmp %q error = %v", test.state, err)
		}

		_, snmp, _ := fake.state()
		if snmp != test.want || len(fake.query(saveRequest)) != test.saves ||
			!strings.Contains(out.String(), "sw1: SNMP agent "+test.shown+"\n") {
			t.Fatalf("snmp %q: agent %s, saves %q, output %q", test.state, snmp, fake.query(saveRequest), out)
		}
	}

	_, address := newFakeSwitch(t, flatUsers)
	args := action.NewArgs()
	args.Set(uniform.ParamState, "off")
	req, _ := switchtest.Request(t, switches.TPLinkLegacy, address, t.TempDir(), args)

	err := switchtest.Run(t, Specs(), req, uniform.SNMP)
	if !errors.Is(err, action.ErrArguments) {
		t.Fatalf("snmp state=off error = %v; want ErrArguments", err)
	}
}

func TestT2600GGoesToTheConsole(t *testing.T) {
	t.Parallel()

	fake, address := newFakeSwitch(t, flatUsers)
	fake.mu.Lock()
	fake.rows = true
	fake.mu.Unlock()

	req, _ := switchtest.Request(t, switches.TPLinkLegacy, address, t.TempDir(), action.NewArgs())

	err := switchtest.Run(t, Specs(), req, uniform.Interfaces)
	if err == nil || !strings.Contains(err.Error(), "telnet") {
		t.Fatalf("interfaces of a T2600G error = %v; want the telnet connection to fail", err)
	}

	if len(fake.query(portPage)) != 0 || fake.isLoggedIn() {
		t.Fatalf("the T2600G web was used (%q) or left open", fake.query(portPage))
	}
}

// An error page saved as a backup before the switch was told apart must not go back into it.
func TestRestoreSendsNoFileThatIsNoConfiguration(t *testing.T) {
	t.Parallel()

	fake, address := newFakeSwitch(t, flatUsers)
	req, out := switchtest.Request(t, switches.TPLinkLegacy, address, t.TempDir(), action.NewArgs())

	path, err := uniform.SaveBackup(req, ".cfg", []byte(errorPage))
	if err != nil {
		t.Fatal(err)
	}

	req.Args.Set(uniform.ParamFile, filepath.Base(path))

	err = restoreWaiting(t.Context(), req, time.Second)
	if err == nil || !errors.Is(err, action.ErrArguments) || !strings.Contains(err.Error(), "nothing sent") {
		t.Fatalf("restore = %v; output %s", err, out)
	}

	if _, _, uploads := fake.state(); len(uploads) != 0 || len(fake.query("/")) != 0 {
		t.Fatalf("the switch was asked: uploads %q, logins %q", uploads, fake.query("/"))
	}
}

func TestRestoreUploadsTheFormAndLoadsTheNextPage(t *testing.T) {
	t.Parallel()

	fake, address := newFakeSwitch(t, flatUsers)
	req, out := switchtest.Request(t, switches.TPLinkLegacy, address, t.TempDir(), action.NewArgs())

	path, err := uniform.SaveBackup(req, ".cfg", []byte(testConfig))
	if err != nil {
		t.Fatal(err)
	}

	req.Args.Set(uniform.ParamFile, filepath.Base(path))

	err = restoreWaiting(t.Context(), req, time.Second)
	if err != nil {
		t.Fatalf("restore error = %v; output %s", err, out)
	}

	_, _, uploads := fake.state()
	if len(uploads) != 1 || uploads[0]["filename"] != filepath.Base(path) ||
		uploads[0]["content"] != testConfig || uploads[0]["Upgrade"] != "Restore Config" ||
		uploads[0]["_tid_"] != testTID || uploads[0]["unit"] != "" {
		t.Fatalf("uploads = %q", uploads)
	}

	err = req.Masker.Flush()
	if err != nil {
		t.Fatal(err)
	}

	if len(fake.query("/userRpm/"+restoreNext)) != 1 || fake.isLoggedIn() ||
		!strings.Contains(out.String(), "applied the file without rebooting") {
		t.Fatalf("restore did not load %s or log out; output %q", restoreNext, out)
	}

	req.Args.Set(uniform.ParamFile, "sw1.txt")

	err = switchtest.Run(t, Specs(), req, uniform.Restore)
	if !errors.Is(err, action.ErrArguments) {
		t.Fatalf("restore of a .txt error = %v; want ErrArguments", err)
	}
}

func TestRestorePartsSendTheUnitOfTheT2600G(t *testing.T) {
	t.Parallel()

	page := switches.OneLine(
		"var unit = [\r\n1];\r\n<select id=\"unit_select\" name=\"unit\">" + testPage("restore.htm"),
	)
	page = strings.ReplaceAll(page, `name="Upgrade"`, "")

	parts := restoreParts(page, "sw1.cfg", []byte("config"), testTID)

	shown := make([]string, 0, len(parts))
	for _, part := range parts {
		shown = append(shown, part.Name+"="+part.Value+part.File+string(part.Data))
	}

	if got := strings.Join(shown, " "); got != "unit=1 filename=sw1.cfgconfig _tid_="+testTID {
		t.Fatalf("T2600G restore parts = %q", got)
	}
}

func TestRestoreTellsTheSwitchRefusedTheFile(t *testing.T) {
	t.Parallel()

	for _, refused := range []string{restoreAction, "/userRpm/" + restoreNext} {
		fake, _ := newFakeSwitch(t, flatUsers)
		server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			if request.URL.Path == refused {
				http.Error(writer, errorPage, http.StatusInternalServerError)

				return
			}

			fake.ServeHTTP(writer, request)
		}))
		t.Cleanup(server.Close)

		req, out := switchtest.Request(t, switches.TPLinkLegacy, strings.TrimPrefix(server.URL, "http://"),
			t.TempDir(), action.NewArgs())

		path, err := uniform.SaveBackup(req, ".cfg", []byte(testConfig))
		if err != nil {
			t.Fatal(err)
		}

		req.Args.Set(uniform.ParamFile, filepath.Base(path))

		err = restoreWaiting(t.Context(), req, time.Second)
		if !errors.Is(err, switches.ErrUnexpected) {
			t.Errorf("restore with %s answering HTTP 500 = %v; output:\n%s", refused, err, out)
		}
	}
}

// The page read back may have fewer ports than the one the change was made from.
func TestDescriptionsReadBackFromAShorterPage(t *testing.T) {
	t.Parallel()

	req, _ := switchtest.Request(t, switches.TPLinkLegacy, "192.0.2.5", t.TempDir(), action.NewArgs())
	change := portRow{
		label: "1/0/1", description: "Printer", state: "", speed: "", flowControl: "", row: 1, inLAG: false,
	}

	err := checkDescriptions(req, []portRow{change}, nil)
	if !errors.Is(err, switches.ErrUnexpected) {
		t.Fatalf("checkDescriptions() = %v; want ErrUnexpected", err)
	}
}

// cancelling is an output that ends the run at its first line.
type cancelling struct{ cancel context.CancelFunc }

func (c cancelling) Write(data []byte) (int, error) {
	c.cancel()

	return len(data), nil
}

// The end of a run while the switch reboots does not tell that it did not come back.
func TestARestoreCancelledWhileTheSwitchRebootsTellsIt(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.NotFoundHandler())
	host := strings.TrimPrefix(server.URL, "http://")
	// The switch leaves the network at once.
	server.Close()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	req, _ := switchtest.Request(t, switches.TPLinkLegacy, host, t.TempDir(), action.NewArgs())
	req = action.NewRequest(req.Config, req.Name, req.Device, req.Args, secret.NewMasker(cancelling{cancel: cancel}))

	err := (&Session{web: web.New(host), tid: testTID}).applied(ctx, req, time.Second)
	if err == nil || !errors.Is(err, context.Canceled) || strings.Contains(err.Error(), "come back") {
		t.Fatalf("applied() of a cancelled run = %v; want context canceled alone", err)
	}
}
