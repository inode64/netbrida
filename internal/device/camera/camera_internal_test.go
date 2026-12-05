package camera

import (
	"bytes"
	"crypto/md5" //nolint:gosec // The fake cameras check HTTP Digest, which is MD5.
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/secret"
	"github.com/inode64/netbrida/internal/transport/web"
)

const (
	rightPassword = "Right-Passw0rd"
	testToken     = "TokenOfTheTest"
)

// fakeDigest is a Dahua or Hikvision camera: it serves pages by request URI to requests answering its
// Digest challenge for admin and rightPassword, checked with its own computation, and counts requests.
type fakeDigest struct {
	pages    map[string]string
	requests int
	lock     sync.Mutex
}

func (f *fakeDigest) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	const realm, nonce = "Login to camera", "207847177"

	f.lock.Lock()
	f.requests++
	f.lock.Unlock()

	md5hex := func(text string) string {
		sum := md5.Sum([]byte(text)) //nolint:gosec // HTTP Digest is MD5, as the cameras ask.

		return hex.EncodeToString(sum[:])
	}

	fields := map[string]string{}

	for field := range strings.SplitSeq(strings.TrimPrefix(request.Header.Get("Authorization"), "Digest "), ", ") {
		name, value, _ := strings.Cut(field, "=")
		fields[name] = strings.Trim(value, `"`)
	}

	want := md5hex(strings.Join([]string{
		md5hex("admin:" + realm + ":" + rightPassword), nonce, fields["nc"], fields["cnonce"], "auth",
		md5hex(request.Method + ":" + request.URL.RequestURI()),
	}, ":"))
	if fields["response"] != want {
		writer.Header().Set("WWW-Authenticate", `Digest realm="`+realm+`", qop="auth", nonce="`+nonce+`"`)
		writer.WriteHeader(http.StatusUnauthorized)

		return
	}

	page, ok := f.pages[request.URL.RequestURI()]
	if !ok {
		http.NotFound(writer, request)

		return
	}

	_, _ = io.WriteString(writer, page) //nolint:errcheck // Test server.
}

func (f *fakeDigest) count() int {
	f.lock.Lock()
	defer f.lock.Unlock()

	return f.requests
}

func request(t *testing.T, address, family, password string, args map[string]any) (*action.Request, *bytes.Buffer) {
	t.Helper()

	cfg, err := config.Parse([]byte("global:\n  user: admin\n  password: " + password + "\ndevices:\n  cam1:\n" +
		"    address: " + address + "\n    type: camera\n    family: " + family + "\n"))
	if err != nil {
		t.Fatal(err)
	}

	values := action.NewArgs()
	for name, value := range args {
		values.Set(name, value)
	}

	var out bytes.Buffer

	req := action.NewRequest(cfg, "cam1", cfg.Devices["cam1"], values, secret.NewMasker(&out))
	req.Family = family

	return req, &out
}

// run runs the function name of Specs on req and returns what it printed.
func run(t *testing.T, req *action.Request, out *bytes.Buffer, name string) (string, error) {
	t.Helper()

	for _, spec := range Specs() {
		if spec.Name != name {
			continue
		}

		err := spec.Run(t.Context(), req)

		flushErr := req.Masker.Flush()
		if flushErr != nil {
			t.Fatal(flushErr)
		}

		return out.String(), err
	}

	t.Fatalf("no function %s", name)

	return "", nil
}

func serve(t *testing.T, handler http.Handler, secure bool) string {
	t.Helper()

	server := httptest.NewUnstartedServer(handler)
	if secure {
		server.StartTLS()
	} else {
		server.Start()
	}

	t.Cleanup(server.Close)

	return strings.TrimPrefix(strings.TrimPrefix(server.URL, "http://"), "https://")
}

func TestDahuaUptimeAndClock(t *testing.T) {
	t.Parallel()

	// Answers as DAHUA HTTP API FOR IPC 1.40 gives them; the clock is that of a camera left in 2000.
	address := serve(t, &fakeDigest{pages: map[string]string{
		dahuaType:    "type=IPC-HDW1431S\r\n",
		dahuaName:    "name=Entrada\r\n",
		dahuaVersion: "version=2.800.0000016.0.R,build:2022-07-28\r\n",
		dahuaTime:    "result=2000-1-6 8:48:38\r\n",
	}, requests: 0, lock: sync.Mutex{}}, false)

	req, out := request(t, address, Dahua, rightPassword, nil)

	output, err := run(t, req, out, uniform.Uptime)
	if err != nil {
		t.Fatal(err)
	}

	if output != "name: Entrada\nmodel: IPC-HDW1431S\nfirmware: 2.800.0000016.0.R,build:2022-07-28\n" {
		t.Fatalf("uptime output = %q", output)
	}

	req, out = request(t, address, Dahua, rightPassword, nil)

	output, err = run(t, req, out, uniform.Clock)
	if err != nil {
		t.Fatal(err)
	}

	for _, want := range []string{
		"device: 2000-01-06 08:48:38 (no UTC offset", "shown:  result=2000-1-6 8:48:38",
		"behind this host",
	} {
		if !strings.Contains(output, want) {
			t.Errorf("clock output lacks %q:\n%s", want, output)
		}
	}
}

func TestHikvisionUptimeAndClock(t *testing.T) {
	t.Parallel()

	address := serve(t, &fakeDigest{pages: map[string]string{
		hikvisionInfo: `<?xml version="1.0" encoding="UTF-8"?>
<DeviceInfo version="2.0" xmlns="http://www.hikvision.com/ver20/XMLSchema">
<deviceName>Muelle 3</deviceName>
<model>DS-2CD2143G2-I</model>
<firmwareVersion>V5.7.12</firmwareVersion>
</DeviceInfo>`,
		hikvisionTime: `<?xml version="1.0" encoding="UTF-8"?>
<Time version="2.0" xmlns="http://www.hikvision.com/ver20/XMLSchema">
<timeMode>NTP</timeMode>
<localTime>2026-12-05T21:17:28+01:00</localTime>
<timeZone>CST-1:00:00</timeZone>
</Time>`,
	}, requests: 0, lock: sync.Mutex{}}, false)

	req, out := request(t, address, Hikvision, rightPassword, nil)

	output, err := run(t, req, out, uniform.Uptime)
	if err != nil {
		t.Fatal(err)
	}

	if output != "name: Muelle 3\nmodel: DS-2CD2143G2-I\nfirmware: V5.7.12\n" {
		t.Fatalf("uptime output = %q", output)
	}

	req, out = request(t, address, Hikvision, rightPassword, nil)

	output, err = run(t, req, out, uniform.Clock)
	if err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(output, "device: 2026-12-05 21:17:28 +01:00\nshown:  <localTime>") {
		t.Fatalf("clock output = %q", output)
	}
}

func TestCheckTriesAWrongPasswordOnce(t *testing.T) {
	t.Parallel()

	for family, path := range map[string]string{Dahua: dahuaType, Hikvision: hikvisionInfo} {
		camera := &fakeDigest{pages: map[string]string{path: "ok"}, requests: 0, lock: sync.Mutex{}}
		address := serve(t, camera, false)

		req, out := request(t, address, family, rightPassword, nil)

		output, err := run(t, req, out, uniform.Check)
		if err != nil || output != "cam1 ("+family+"): web login as admin accepted\n" {
			t.Fatalf("%s check = %q, %v", family, output, err)
		}

		req, out = request(t, address, family, "Wrong-Passw0rd", nil)
		before := camera.count()

		_, err = run(t, req, out, uniform.Check)
		// One request without credentials and one answering the challenge, never a second password attempt.
		if !errors.Is(err, errLogin) || camera.count()-before != 2 {
			t.Fatalf("%s check with a wrong password: %v after %d requests", family, err, camera.count()-before)
		}

		req, out = request(t, address, family, rightPassword, map[string]any{uniform.ParamVia: uniform.ViaConsole})

		_, err = run(t, req, out, uniform.Check)
		if !errors.Is(err, action.ErrUnsupported) {
			t.Fatalf("%s check via console: %v; want ErrUnsupported", family, err)
		}
	}
}

// fakeReolink is a Reolink camera answering its JSON API over HTTPS with one account; detail, when set, is
// how it refuses every login.
type fakeReolink struct {
	detail  string
	logouts int
	lock    sync.Mutex
}

func (f *fakeReolink) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	var commands []struct {
		Param struct {
			User struct {
				UserName string
				Password string
			}
		}
		Cmd string
	}

	body, err := io.ReadAll(request.Body)
	if err == nil {
		err = decode(body, &commands)
	}

	if err != nil || len(commands) != 1 || request.URL.Path != reolinkAPI ||
		request.URL.Query().Get("cmd") != commands[0].Cmd {
		http.Error(writer, "bad request", http.StatusBadRequest)

		return
	}

	command := commands[0]
	refuse := func(detail string, code int) string {
		return `[{"cmd":"` + command.Cmd + `","code":1,"error":{"detail":"` + detail + `","rspCode":` +
			strconv.Itoa(code) + `}}]`
	}

	var answer string

	switch {
	case command.Cmd == reolinkLogin:
		answer = f.login(command.Param.User.UserName, command.Param.User.Password)
	case request.URL.Query().Get("token") != testToken:
		answer = refuse("please login first", -6)
	case command.Cmd == "Logout":
		f.lock.Lock()
		f.logouts++
		f.lock.Unlock()

		answer = "7f3a"
	case command.Cmd == "GetDevInfo":
		answer = `[{"cmd":"GetDevInfo","code":0,"value":{"DevInfo":{"firmVer":"v3.0.0.4867_2505072124",` +
			`"hardVer":"IPC_NT13NA68MP","model":"RLC-510A","name":"Patio","serial":"00000000000000"}}}]`
	case command.Cmd == "GetTime":
		answer = `[{"cmd":"GetTime","code":0,"value":{"Time":{"day":5,"hour":21,"hourFmt":0,"min":17,` +
			`"mon":12,"sec":28,"timeFmt":"DD/MM/YYYY","timeZone":-3600,"year":2026}}}]`
	default:
		answer = refuse("not supported", -9)
	}

	_, _ = io.WriteString(writer, answer) //nolint:errcheck // Test server.
}

// login answers Login: a refusal with detail when set, else a token for admin and rightPassword only.
func (f *fakeReolink) login(user, password string) string {
	refuse := func(detail string) string {
		return `[{"cmd":"Login","code":1,"error":{"detail":"` + detail + `","rspCode":-7}}]`
	}

	switch {
	case f.detail != "":
		return refuse(f.detail)
	case user == "admin" && password == rightPassword:
		return `[{"cmd":"Login","code":0,"value":{"Token":{"leaseTime":3600,"name":"` + testToken + `"}}}]`
	default:
		return refuse("login failed")
	}
}

func (f *fakeReolink) count() int {
	f.lock.Lock()
	defer f.lock.Unlock()

	return f.logouts
}

func TestReolinkLogsInReadsAndLogsOut(t *testing.T) {
	t.Parallel()

	camera := &fakeReolink{detail: "", logouts: 0, lock: sync.Mutex{}}
	address := serve(t, camera, true)

	req, out := request(t, address, Reolink, rightPassword, nil)

	output, err := run(t, req, out, uniform.Uptime)
	if err != nil {
		t.Fatal(err)
	}

	if output != "name: Patio\nmodel: RLC-510A\nfirmware: v3.0.0.4867_2505072124\n" || camera.count() != 1 {
		t.Fatalf("uptime output = %q after %d logouts", output, camera.count())
	}

	req, out = request(t, address, Reolink, rightPassword, nil)

	output, err = run(t, req, out, uniform.Clock)
	if err != nil {
		t.Fatal(err)
	}

	if !strings.Contains(output, "device: 2026-12-05 21:17:28 (no UTC offset") ||
		!strings.Contains(output, "shown:  GetTime 2026-12-05 21:17:28") || camera.count() != 2 {
		t.Fatalf("clock output = %q after %d logouts", output, camera.count())
	}
}

func TestReolinkTellsARefusedPasswordFromALockout(t *testing.T) {
	t.Parallel()

	for detail, want := range map[string]error{"": errLogin, "Login has been locked": errBlocked} {
		camera := &fakeReolink{detail: detail, logouts: 0, lock: sync.Mutex{}}
		address := serve(t, camera, true)

		req, out := request(t, address, Reolink, "Wrong-Passw0rd", nil)

		_, err := run(t, req, out, uniform.Check)
		if !errors.Is(err, want) || camera.count() != 0 {
			t.Fatalf("detail %q: %v after %d logouts; want %v", detail, err, camera.count(), want)
		}
	}
}

func TestFamilyIsNeverGuessed(t *testing.T) {
	t.Parallel()

	_, err := resolve(t.Context(), nil, "cam1", nil)
	if !errors.Is(err, ErrFamily) {
		t.Fatalf("resolve error = %v; want ErrFamily", err)
	}
}

func TestOnlyARefusedConnectionCountsAsRefused(t *testing.T) {
	t.Parallel()

	listener, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	closed := listener.Addr().String()

	err = listener.Close()
	if err != nil {
		t.Fatal(err)
	}

	_, err = web.New(closed).Get(t.Context(), hikvisionInfo)
	if !refused(err) {
		t.Fatalf("a closed port: refused(%v) = false", err)
	}

	address := serve(t, &fakeDigest{pages: nil, requests: 0, lock: sync.Mutex{}}, false)

	response, err := web.New(address).Get(t.Context(), hikvisionInfo)
	if err != nil {
		t.Fatalf("an answering camera: %v (refused: %t)", err, refused(err))
	}

	if response.Status != http.StatusUnauthorized {
		t.Fatalf("an answering camera answered %d", response.Status)
	}
}
