package tplinklegacy

import (
	"bytes"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/switches"
	"github.com/inode64/netbrida/internal/secret"
	"github.com/inode64/netbrida/internal/transport/web"
)

const (
	testTID      = "0123abcd89ef4567"
	testPassword = "Secret123"
)

// fakeSwitch answers like the web of an older TP-Link: the session belongs to the client, not to a cookie.
type fakeSwitch struct {
	queries      map[string][]string
	name         string
	users        string
	snmp         string
	descriptions []string
	uploads      []map[string]string
	loggedIn     bool
	rows         bool
	mu           sync.Mutex
}

func newFakeSwitch(t *testing.T, users string) (*fakeSwitch, string) {
	t.Helper()

	fake := &fakeSwitch{
		queries: map[string][]string{}, name: "SW-OLD", users: users, snmp: "1",
		descriptions: []string{"Uplink", "", "", "Old trunk"}, uploads: nil, loggedIn: false, rows: false,
		mu: sync.Mutex{},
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
		page = `<input name="txt_ip"><input name="sl_srvstatus">var bcListInfo = new Array("192.0.2.10", 7, 2);`
	case "/userRpm/ConfigsaveFileRpm.htm":
		page = "var result = new Array(\r\n0,\r\n0);"
	case "/userRpm/UserManageRpm.htm":
		page = f.users
		if query.Get("type") == "modify" {
			page = `var tip = "ok";`
		}
	default:
		page = f.uniformPage(request)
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

func testRequest(t *testing.T, address string, args action.Args) (*action.Request, *bytes.Buffer) {
	t.Helper()

	cfg, err := config.Parse(fmt.Appendf(nil, "global:\n  user: admin\n  password: %s\n  server: 192.0.2.10\n"+
		"  backups: %s\ndevices:\n  sw1:\n    address: %q\n    type: switch\n", testPassword, t.TempDir(), address))
	if err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer

	req := action.NewRequest(cfg, "sw1", cfg.Devices["sw1"], args, secret.NewMasker(&out))
	req.Family = switches.TPLinkLegacy

	return req, &out
}

func runSpec(t *testing.T, req *action.Request, name string) error {
	t.Helper()

	for _, spec := range Specs() {
		if spec.Name == name {
			err := spec.Run(t.Context(), req)

			flushErr := req.Masker.Flush()
			if err == nil {
				err = flushErr
			}

			return err
		}
	}

	t.Fatalf("no function %s", name)

	return nil
}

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

	req, _ := testRequest(t, address, action.NewArgs())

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
	req, out := testRequest(t, address, args)

	err := runSpec(t, req, "configure")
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
	req, out := testRequest(t, address, action.NewArgs())

	err := runSpec(t, req, "backup")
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

			err = session.ChangePassword(t.Context(), "admin", testPassword, "New pass&")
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
