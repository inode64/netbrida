package tplinknew

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/switches"
	"github.com/inode64/netbrida/internal/secret"
	"github.com/inode64/netbrida/internal/transport/telnet"
	"github.com/inode64/netbrida/internal/transport/web"
)

const (
	testTID      = "a1b2c3d4e5f60718"
	testPassword = "Secret123"
)

// fakeSwitch answers like the JSON web of a newer TP-Link.
type fakeSwitch struct {
	bodies map[string][]string
	mu     sync.Mutex
}

func newFakeSwitch(t *testing.T) (*fakeSwitch, string) {
	t.Helper()

	fake := &fakeSwitch{bodies: map[string][]string{}, mu: sync.Mutex{}}
	server := httptest.NewServer(fake)
	t.Cleanup(server.Close)

	return fake, strings.TrimPrefix(server.URL, "http://")
}

func (f *fakeSwitch) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	body, _ := io.ReadAll(request.Body) //nolint:errcheck // Test server.

	f.mu.Lock()
	f.bodies[request.URL.Path] = append(f.bodies[request.URL.Path], string(body))
	f.mu.Unlock()

	if request.URL.Path != "/" && request.URL.Path != "/data/login.json" &&
		(request.URL.Query().Get("_tid_") != testTID || request.URL.Query().Get("usrLvl") != "1") {
		writer.WriteHeader(http.StatusForbidden)

		return
	}

	_, _ = io.WriteString(writer, answer(request.URL.Path, string(body))) //nolint:errcheck // Test server.
}

func answer(path, body string) string {
	switch path {
	case "/":
		return `<script src="js/su/su.js"></script>`
	case "/data/login.json":
		var credentials map[string]string
		if json.Unmarshal([]byte(body), &credentials) != nil {
			return "bad request"
		}

		switch credentials["password"] {
		case testPassword:
			return `{"success":true,"data":{"_tid_":"` + testTID + `","usrLvl":1}}`
		case "locked":
			return `{"success":false,"errorcode":229438,"waitTime":300}`
		case "html":
			return `<html>sessions full</html>`
		default:
			return `{"success":false,"errorcode":1}`
		}
	case "/data/userManagement.json":
		if strings.Contains(body, `"load"`) {
			return `{"success":true,"data":[{"user_name":"guest","user_level":0},` +
				`{"user_name":"admin","user_level":1,"user_status":1}]}`
		}

		return `{"success":true,"errorcode":0}`
	case "/data/systemTimeConfig.json":
		return `{"success":true,"data":{"session":"` + testTID + `","time_mode":1}}`
	default:
		return `{"success":true}`
	}
}

func (f *fakeSwitch) received(path string) []string {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.bodies[path]
}

func TestLoginTellsWrongPasswordsFromLockouts(t *testing.T) {
	t.Parallel()

	_, address := newFakeSwitch(t)

	session, err := login(t.Context(), web.New(address), "admin", testPassword)
	if err != nil || session.Token() != testTID {
		t.Fatalf("login = %v, %v; want token %s", session, err, testTID)
	}

	_, err = login(t.Context(), web.New(address), "admin", "wrong")
	if !errors.Is(err, switches.ErrLogin) {
		t.Fatalf("wrong password error = %v; want ErrLogin", err)
	}

	_, err = login(t.Context(), web.New(address), "admin", "locked")
	if !errors.Is(err, switches.ErrBlocked) || !strings.Contains(err.Error(), "wait 300 s") {
		t.Fatalf("locked login error = %v; want ErrBlocked with the wait", err)
	}

	_, err = login(t.Context(), web.New(address), "admin", "html")
	if !errors.Is(err, switches.ErrBlocked) {
		t.Fatalf("non-JSON login error = %v; want ErrBlocked", err)
	}
}

func TestChangePasswordUpdatesTheUserRow(t *testing.T) {
	t.Parallel()

	fake, address := newFakeSwitch(t)

	session, err := login(t.Context(), web.New(address), "admin", testPassword)
	if err != nil {
		t.Fatal(err)
	}

	err = session.ChangePassword(t.Context(), "admin", testPassword, "N3w\"pass")
	if err != nil {
		t.Fatal(err)
	}

	bodies := fake.received("/data/userManagement.json")
	if len(bodies) != 2 {
		t.Fatalf("user management requests = %q", bodies)
	}

	var update struct {
		Operation string           `json:"operation"`
		New       []map[string]any `json:"new"`
	}

	err = json.Unmarshal([]byte(bodies[1]), &update)
	if err != nil || update.Operation != "update" || len(update.New) != 1 {
		t.Fatalf("update = %q, %v", bodies[1], err)
	}

	row := update.New[0]
	for name, want := range map[string]any{
		"user_name": "admin", "user_level": 1.0, "user_status": 1.0, "old_password": testPassword,
		"old_pwd": testPassword, "new_password": "N3w\"pass", "new_pwd": "N3w\"pass",
	} {
		if row[name] != want {
			t.Fatalf("update row %s = %v; want %v (row %v)", name, row[name], want, row)
		}
	}
}

func testRequest(t *testing.T, address string, args action.Args) (*action.Request, *bytes.Buffer) {
	t.Helper()

	cfg, err := config.Parse(fmt.Appendf(nil, "global:\n  user: admin\n  password: %s\n  server: 192.0.2.10\n"+
		"devices:\n  sw1:\n    address: %q\n    type: switch\n", testPassword, address))
	if err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer

	req := action.NewRequest(cfg, "sw1", cfg.Devices["sw1"], args, secret.NewMasker(&out))
	req.Family = switches.TPLinkNew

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

func TestJSONSendsEachBodyAndHidesTheToken(t *testing.T) {
	t.Parallel()

	fake, address := newFakeSwitch(t)

	args := action.NewArgs()
	args.Set("requests", []string{`/data/systemTimeConfig.json {"operation":"load"}`})
	req, out := testRequest(t, address, args)

	err := runSpec(t, req, "json")
	if err != nil {
		t.Fatalf("json error = %v; output %s", err, out)
	}

	text := out.String()
	if !strings.Contains(text, `== /data/systemTimeConfig.json {"operation":"load"}`) ||
		!strings.Contains(text, `"time_mode":1`) || strings.Contains(text, testTID) {
		t.Fatalf("json output = %q", text)
	}

	if got := fake.received("/data/logout.json"); len(got) != 1 {
		t.Fatalf("logout requests = %q; want one", got)
	}

	args = action.NewArgs()
	args.Set("requests", []string{"/data/systemTimeConfig.json not-json"})
	req, _ = testRequest(t, address, args)

	err = runSpec(t, req, "json")
	if !errors.Is(err, action.ErrArguments) {
		t.Fatalf("json with a bad body error = %v; want ErrArguments", err)
	}
}

func TestDialogsParseWithTheirVariables(t *testing.T) {
	t.Parallel()

	variables := map[string]string{
		"USER": "admin", "PASSWORD": testPassword, "SERVER": "192.0.2.10", "IMAGE": "tplink/fw.bin",
	}

	steps, err := telnet.ParseDialog(timeDialog, variables)
	if err != nil || len(steps) != 11 || steps[4].Send != "system-time ntp UTC+01:00 192.0.2.10 192.0.2.10 12" {
		t.Fatalf("time dialog = %+v, %v", steps, err)
	}

	steps, err = telnet.ParseDialog(firmwareDialog, variables)
	if err != nil || len(steps) != 6 ||
		steps[3].Send != "firmware upgrade ip-address 192.0.2.10 filename tplink/fw.bin" {
		t.Fatalf("firmware dialog = %+v, %v", steps, err)
	}

	// Only the question about rebooting gets the second Y.
	last := steps[len(steps)-1].Pattern
	if !last.MatchString("Reboot the switch now? (Y/N)") || last.MatchString("Continue? (Y/N)") {
		t.Fatalf("reboot step pattern %q", last)
	}
}

func TestDialogFunctionsCheckTheirArguments(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		function, param, value string
	}{
		{function: "time", param: "name", value: "SW1"},
		{function: "firmware-tftp", param: "image", value: "../etc/passwd"},
		{function: "firmware-tftp", param: "image", value: "fw.bin\nreload"},
	} {
		args := action.NewArgs()
		args.Set(test.param, test.value)
		req, _ := testRequest(t, "192.0.2.1", args)

		err := runSpec(t, req, test.function)
		if !errors.Is(err, action.ErrArguments) {
			t.Fatalf("%s %s=%q error = %v; want ErrArguments", test.function, test.param, test.value, err)
		}
	}
}
