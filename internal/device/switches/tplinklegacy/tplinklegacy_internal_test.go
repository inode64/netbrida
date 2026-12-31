package tplinklegacy

import (
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"syscall"
	"testing"
	"testing/synctest"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/device/switches"
	"github.com/inode64/netbrida/internal/device/switches/switchtest"
	"github.com/inode64/netbrida/internal/secret"
	"github.com/inode64/netbrida/internal/transport/web"
)

const (
	testTID      = "0123abcd89ef4567"
	testPassword = switchtest.Password
	configPage   = "/userRpm/Config.cfg"
	// testConfig is a configuration as the switches write it: the mark and the model first.
	testConfig = "!TL-SG3210\n#\nhostname \"SW-OLD\"\n#\nend\n"
	// errorPage is what a switch whose web has no page of the backup answers, with HTTP 501.
	errorPage = "Web Server Error Report:<HR>\n<H2>Server Error: 501 Not Implemented</H2><HR>\r\n" +
		"<H2>File not found</H2><HR>\r\n<H2>/userRpm/Config.cfg</H2><HR>\r\n" +
		"<HR>please mail problems to support@tp-link.com"
)

// otherServer is the NTP and syslog server a switch had.
const otherServer = "192.0.2.1"

// otherInterval is the hours between NTP requests a switch had.
const otherInterval = "12"

// fakeSwitch answers like the web of an older TP-Link: the session belongs to the client, not to a cookie.
type fakeSwitch struct {
	portStates map[int]string
	queries    map[string][]string
	name       string
	users      string
	snmp       string
	zone       string
	summer     string
	// ntp and syslog are the servers the switch has.
	ntp    string
	syslog string
	// interval is the hours between two requests to the NTP server.
	interval string
	// config is what the page of the backup answers, with configStatus as its HTTP status.
	config       string
	descriptions []string
	// communities are the entries of bcListInfo: name, access and view.
	communities  []string
	uploads      []map[string]string
	configStatus int
	loggedIn     bool
	rows         bool
	mu           sync.Mutex
}

func newFakeSwitch(t *testing.T, users string) (*fakeSwitch, string) {
	t.Helper()

	fake := &fakeSwitch{
		portStates:   map[int]string{},
		queries:      map[string][]string{},
		name:         "SW-OLD",
		users:        users,
		snmp:         "1",
		zone:         "800",
		summer:       "0,0,0",
		ntp:          otherServer,
		syslog:       otherServer,
		interval:     otherInterval,
		descriptions: []string{"Uplink", "", "", "Old trunk"},
		communities:  []string{`"public", 2, "viewDefault"`},
		uploads:      nil,
		config:       testConfig,
		configStatus: http.StatusOK,
		loggedIn:     false,
		rows:         false,
		mu:           sync.Mutex{},
	}
	server := httptest.NewServer(fake)
	t.Cleanup(server.Close)

	return fake, strings.TrimPrefix(server.URL, "http://")
}

func (f *fakeSwitch) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.queries[request.URL.Path] = append(f.queries[request.URL.Path], request.URL.RawQuery)
	query := request.URL.Query()

	var page string

	switch request.URL.Path {
	case "/":
		page = `<frameset><frame src="/logon/LogonRpm.htm"></frameset>`
		if f.loggedIn {
			page = `<script>var g_tid = '` + testTID + `';</script><frame src="frames/Menu.htm">`
		}
	case "/logon/LogonRpm.htm":
		f.loggedIn = request.PostFormValue("username") == "admin" &&
			request.PostFormValue("password") == testPassword && request.PostFormValue("logon") == "Login"
	case "/userRpm/Logout.htm":
		if query.Get("_tid_") == testTID {
			f.loggedIn = false
		}
	case "/userRpm/SystemDescriRpm.htm":
		if query.Has("sysName") {
			f.name = query.Get("sysName")
		}

		page = fmt.Sprintf(
			"<input name=\"sysName\">\r\nvar gSysInfo = new Array(\r\n%q,\r\n\"Rack 1\",\r\n\"ops\");",
			f.name,
		)
	case "/userRpm/SyslogServerRpm.htm":
		f.syslog = map[bool]string{true: switchtest.Server, false: f.syslog}[query.Get("txt_ip") == switchtest.Server]
		page = `<input name="txt_ip"><input name="sl_srvstatus">var bcListInfo = new Array("` + f.syslog + `", 7, 2);`
	case "/userRpm/ConfigsaveFileRpm.htm":
		page = "var result = new Array(\r\n0,\r\n0);"
	case "/userRpm/UserManageRpm.htm":
		page = f.users
		if query.Get("type") == "modify" {
			page = `var tip = "ok";`
		}
	default:
		page = f.uniformPage(writer, request)
	}

	_, _ = writer.Write([]byte(page)) //nolint:errcheck // Test server.
}

func (f *fakeSwitch) setLoggedIn(loggedIn bool) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.loggedIn = loggedIn
}

func (f *fakeSwitch) isLoggedIn() bool {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.loggedIn
}

func (f *fakeSwitch) query(path string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.queries[path]
}

const flatUsers = "var userManageList = new Array(\r\n\"admin\", 1, 1,\r\n\"guest\", 0, 1,\r\n0,0 );" +
	"\r\nlocation.href = \"UserManageRpm.htm?type=modify&userstatus=\" + s;"

func TestLoginReadsTheTokenFromTheFrameset(t *testing.T) {
	t.Parallel()

	_, address := newFakeSwitch(t, flatUsers)

	session, err := login(t.Context(), web.New(address), "admin", testPassword)
	if err != nil || session.Token() != testTID {
		t.Fatalf("login = %v, %v; want token %s", session, err, testTID)
	}

	_, address = newFakeSwitch(t, flatUsers)

	_, err = login(t.Context(), web.New(address), "admin", "wrong")
	if !errors.Is(err, switches.ErrLogin) {
		t.Fatalf("login with a wrong password error = %v; want ErrLogin", err)
	}
}

// A session left open from this address would make any login look good: it must be closed first.
func TestStaleSessionIsClosedBeforeLogin(t *testing.T) {
	t.Parallel()

	fake, address := newFakeSwitch(t, flatUsers)
	fake.setLoggedIn(true)

	req, _ := switchtest.Request(t, switches.TPLinkLegacy, address, t.TempDir(), action.NewArgs())

	_, err := switches.OpenAs(t.Context(), req, Family(), "admin", "wrong")
	if !errors.Is(err, switches.ErrLogin) {
		t.Fatalf("OpenAs over a stale session error = %v; want ErrLogin", err)
	}

	if got := fake.query("/userRpm/Logout.htm"); len(got) != 1 || got[0] != "_tid_="+testTID {
		t.Fatalf("logout queries = %q; want the stale session closed once", got)
	}
}

func TestConfigureSetsNameAndSyslogAndSaves(t *testing.T) {
	t.Parallel()

	fake, address := newFakeSwitch(t, flatUsers)

	args := action.NewArgs()
	args.Set("name", "SW NEW")
	req, out := switchtest.Request(t, switches.TPLinkLegacy, address, t.TempDir(), args)

	err := switchtest.Run(t, Specs(), req, "configure")
	if err != nil {
		t.Fatalf("configure error = %v; output %s", err, out)
	}

	want := "_tid_=" + testTID + "&sysName=SW+NEW&sysLocation=Rack+1&sysContact=ops&submit=Apply"
	if got := fake.query("/userRpm/SystemDescriRpm.htm"); !slices.Contains(got, want) {
		t.Fatalf("description queries = %q; want %q", got, want)
	}

	want = "_tid_=" + testTID + "&txt_ip=192.0.2.10&sl_srv_level=7&sl_srvstatus=2&chk_1=1&submit=Apply"
	if got := fake.query("/userRpm/SyslogServerRpm.htm"); !slices.Contains(got, want) {
		t.Fatalf("syslog queries = %q; want %q", got, want)
	}

	text := out.String()
	if !strings.Contains(text, "name: SW NEW") || !strings.Contains(text, "configuration saved") ||
		strings.Contains(text, testTID) || fake.isLoggedIn() {
		t.Fatalf("output %q, still logged in %v", text, fake.isLoggedIn())
	}
}

func TestBackupWritesAnOwnerOnlyFile(t *testing.T) {
	t.Parallel()

	_, address := newFakeSwitch(t, flatUsers)
	req, out := switchtest.Request(t, switches.TPLinkLegacy, address, t.TempDir(), action.NewArgs())

	err := switchtest.Run(t, Specs(), req, "backup")
	if err != nil {
		t.Fatal(err)
	}

	files, err := filepath.Glob(filepath.Join(req.Backups(), "sw1-*.cfg"))
	if err != nil || len(files) != 1 {
		t.Fatalf("backups = %v, %v; output %s", files, err, out)
	}

	info, err := os.Stat(files[0])
	if err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("backup mode = %v, %v", info, err)
	}
}

// The T2600G has no Config.cfg: its backup page names a file per unit.
func TestBackupOfAT2600GAsksForItsUnit(t *testing.T) {
	t.Parallel()

	fake, address := newFakeSwitch(t, flatUsers)
	fake.rows, fake.config, fake.configStatus = true, errorPage, http.StatusNotImplemented

	req, out := switchtest.Request(t, switches.TPLinkLegacy, address, t.TempDir(), action.NewArgs())

	err := switchtest.Run(t, Specs(), req, "backup")
	if err != nil {
		t.Fatal(err)
	}

	files, err := filepath.Glob(filepath.Join(req.Backups(), "sw1-*.cfg"))
	if err != nil || len(files) != 1 {
		t.Fatalf("backups = %v, %v; output %s", files, err, out)
	}

	saved, err := os.ReadFile(files[0])
	if err != nil || string(saved) != testConfig {
		t.Fatalf("backup = %q, %v; want the configuration of the unit", saved, err)
	}
}

// A switch without the page of the backup answered its error page, which was saved as the configuration.
func TestBackupRefusesAnAnswerThatIsNoConfiguration(t *testing.T) {
	t.Parallel()

	for name, answer := range map[string]struct {
		page   string
		status int
	}{
		"the error page of the switch":   {page: errorPage, status: http.StatusNotImplemented},
		"the error page with status 200": {page: errorPage, status: http.StatusOK},
		"a configuration and an error":   {page: testConfig, status: http.StatusInternalServerError},
		"a page of the web":              {page: "<HTML><body>login</body></HTML>", status: http.StatusOK},
		"nothing":                        {page: "", status: http.StatusOK},
	} {
		fake, address := newFakeSwitch(t, flatUsers)
		fake.config, fake.configStatus = answer.page, answer.status

		req, out := switchtest.Request(t, switches.TPLinkLegacy, address, t.TempDir(), action.NewArgs())

		err := switchtest.Run(t, Specs(), req, "backup")
		if err == nil || !errors.Is(err, switches.ErrUnexpected) || !strings.Contains(err.Error(), "nothing saved") {
			t.Errorf("%s: backup = %v; output %s", name, err, out)
		}

		files, err := filepath.Glob(filepath.Join(req.Backups(), "*"))
		if err != nil || len(files) != 0 || fake.isLoggedIn() {
			t.Errorf("%s: saved %v (%v), still logged in %t", name, files, err, fake.isLoggedIn())
		}
	}
}

func TestChangePasswordKeepsLevelAndState(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name, users, want string
	}{
		{
			name: "flat", users: flatUsers,
			want: "type=modify&username=admin&usertype=1&userstatus=1&changepwd=true&pwd=New+pass%26&" +
				"confirmpwd=New+pass%26&oldpwd=" + testPassword + "&_tid_=" + testTID,
		},
		{
			name: "rows",
			users: "var userManageList = new Array(\r\n[1, \"admin\", \"Admin\", 1],\r\n" +
				"[2, \"guest\", \"Guest\", 0]);&pwdmode=",
			want: "type=modify&username=admin&usertype=3&pwdmode=1&changepwd=true&pwd=New+pass%26&" +
				"confirmpwd=New+pass%26&oldpwd=" + testPassword + "&_tid_=" + testTID,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake, address := newFakeSwitch(t, test.users)

			session, err := login(t.Context(), web.New(address), "admin", testPassword)
			if err != nil {
				t.Fatal(err)
			}

			err = session.ChangePassword(t.Context(), secret.NewMasker(io.Discard), "admin", testPassword, "New pass&")
			if err != nil {
				t.Fatal(err)
			}

			if got := fake.query("/userRpm/UserManageRpm.htm"); !slices.Contains(got, test.want) {
				t.Fatalf("user queries = %q; want %q", got, test.want)
			}
		})
	}
}

func TestUserLevelRefusesMissingUsers(t *testing.T) {
	t.Parallel()

	for _, page := range []string{
		"no list here",
		"var userManageList = new Array(\r\n\"guest\", 0, 1);",
		"var userManageList = new Array([1, \"admin\", \"Guest\", 1]);",
	} {
		_, _, err := userLevel(switches.OneLine(page), "admin")
		if !errors.Is(err, switches.ErrUnexpected) {
			t.Fatalf("userLevel(%q) error = %v; want ErrUnexpected", page, err)
		}
	}
}

// A switch that does not let in after a firmware is not one whose version did not change.
func TestWaitVersionTellsWhyItDidNotReadIt(t *testing.T) {
	t.Parallel()

	// The client end reserves a port without listening. Closing a listener would let a parallel
	// switch test take the same address during the retries.
	server := httptest.NewUnstartedServer(http.NotFoundHandler())
	t.Cleanup(server.Close)

	client, err := new(net.Dialer).DialContext(t.Context(), "tcp", server.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() {
		closeErr := client.Close()
		if closeErr != nil {
			t.Error(closeErr)
		}
	})

	address := client.LocalAddr().String()

	synctest.Test(t, func(t *testing.T) {
		req, _ := switchtest.Request(t, switches.TPLinkLegacy, address, t.TempDir(), action.NewArgs())

		err := waitVersion(t.Context(), req, "1.0")
		if !errors.Is(err, switches.ErrUnexpected) || !errors.Is(err, syscall.ECONNREFUSED) {
			t.Fatalf("waitVersion() = %v; want why the last login failed", err)
		}
	})
}
