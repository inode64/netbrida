package camera

import (
	"bytes"
	"context"
	"crypto/md5" //nolint:gosec // The fake cameras check HTTP Digest, which is MD5.
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/secret"
	"github.com/inode64/netbrida/internal/transport/web"
)

const (
	getNTP        = "GetNtp"
	getTime       = "GetTime"
	summerOff     = "table.Locales.DSTEnable=false\r\n"
	rightPassword = "Right-Passw0rd"
	testToken     = "TokenOfTheTest"
	testServer    = "192.0.2.254"
)

// oldClock is what a Dahua answers of its clock before it is set.
const oldClock = "result=2026-12-6 9:30:00"

// fakeDigest is a Dahua or Hikvision camera: it serves pages by request URI to requests answering its
// Digest challenge for admin and rightPassword, checked with its own computation, and counts requests. It
// answers OK to the settings of the Dahua API (action=set), which it keeps in order and, for setConfig, in
// the getConfig page of their table.
type fakeDigest struct {
	pages    map[string]string
	sets     []string
	requests int
	// keepsClock answers OK to setCurrentTime and changes nothing.
	keepsClock bool
	lock       sync.Mutex
}

func digestCamera(pages map[string]string) *fakeDigest {
	return &fakeDigest{pages: pages, sets: nil, requests: 0, keepsClock: false, lock: sync.Mutex{}}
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

	if strings.Contains(request.URL.RawQuery, "action=set") {
		f.lock.Lock()
		f.sets = append(f.sets, request.URL.RequestURI())
		f.apply(request.URL.Query())
		f.lock.Unlock()

		_, _ = io.WriteString(writer, "OK\r\n") //nolint:errcheck // Test server.

		return
	}

	f.lock.Lock()
	page, ok := f.pages[request.URL.RequestURI()]
	f.lock.Unlock()

	if !ok {
		http.NotFound(writer, request)

		return
	}

	_, _ = io.WriteString(writer, page) //nolint:errcheck // Test server.
}

// apply takes the clock of setCurrentTime, and keeps each Table.Key=value of a setConfig in the getConfig page of its
// table, replacing the line of the key or adding it; the caller holds the lock.
func (f *fakeDigest) apply(query url.Values) {
	if set := query.Get("time"); set != "" && !f.keepsClock {
		f.pages[dahuaTime] = "result=" + set + "\r\n"
	}

	if query.Get("action") != "setConfig" {
		return
	}

	for _, key := range slices.Sorted(maps.Keys(query)) {
		table, _, found := strings.Cut(key, ".")
		if !found {
			continue
		}

		path, line := dahuaConfig+"getConfig&name="+table, "table."+key+"="+query.Get(key)+"\r\n"
		lines := strings.SplitAfter(f.pages[path], "\n")
		index := slices.IndexFunc(lines, func(old string) bool { return strings.HasPrefix(old, "table."+key+"=") })

		if index < 0 {
			lines = append(lines, line)
		} else {
			lines[index] = line
		}

		f.pages[path] = strings.Join(lines, "")
	}
}

func (f *fakeDigest) count() int {
	f.lock.Lock()
	defer f.lock.Unlock()

	return f.requests
}

func request(t *testing.T, address, family, password string, args map[string]any) (*action.Request, *bytes.Buffer) {
	t.Helper()

	// The server is the address the time function points the camera at; the route to the test server would
	// give the loopback.
	cfg, err := config.Parse([]byte("global:\n  user: admin\n  server: " + testServer + "\n  password: " + password +
		"\ndevices:\n  cam1:\n" +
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

func serve(t *testing.T, handler http.Handler, secure bool) *httptest.Server {
	t.Helper()

	server := httptest.NewUnstartedServer(handler)
	if secure {
		server.StartTLS()
	} else {
		server.Start()
	}

	t.Cleanup(server.Close)

	return server
}

func serverAddress(server *httptest.Server) string {
	return strings.TrimPrefix(strings.TrimPrefix(server.URL, "http://"), "https://")
}

func trustServer(t *testing.T, req *action.Request, server *httptest.Server) {
	t.Helper()

	req.Device.TLS.CAFile = filepath.Join(t.TempDir(), "ca.pem")
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Headers: nil, Bytes: server.Certificate().Raw})

	err := os.WriteFile(req.Device.TLS.CAFile, data, 0o600)
	if err != nil {
		t.Fatal(err)
	}
}

func TestDahuaUptimeAndClock(t *testing.T) {
	t.Parallel()

	// Answers as DAHUA HTTP API FOR IPC 1.40 gives them; the clock is that of a camera left in 2000.
	pages := map[string]string{
		dahuaType:    "type=IPC-HDW1431S\r\n",
		dahuaName:    "name=Entrada\r\n",
		dahuaSerial:  "sn=YZC0GZ05100020\r\n",
		dahuaVersion: "version=2.800.0000016.0.R,build:2022-07-28\r\n",
		dahuaTime:    "result=2000-1-6 8:48:38\r\n",
	}
	endpoint := serve(t, digestCamera(pages), false)

	req, out := request(t, serverAddress(endpoint), Dahua, rightPassword, nil)

	output, err := run(t, req, out, uniform.Uptime)
	if err != nil {
		t.Fatal(err)
	}

	const system = "name: Entrada\nmodel: IPC-HDW1431S\n%sfirmware: 2.800.0000016.0.R,build:2022-07-28\n"
	if output != fmt.Sprintf(system, "serial: YZC0GZ05100020\n") {
		t.Fatalf("uptime output = %q", output)
	}

	// A firmware without getSerialNo answers 404 to it; the rest still shows.
	delete(pages, dahuaSerial)

	withoutSerial := serve(t, digestCamera(pages), false)
	req, out = request(t, serverAddress(withoutSerial), Dahua, rightPassword, nil)

	output, err = run(t, req, out, uniform.Uptime)
	if err != nil || output != fmt.Sprintf(system, "") {
		t.Fatalf("uptime without getSerialNo = %q, %v", output, err)
	}

	req, out = request(t, serverAddress(endpoint), Dahua, rightPassword, nil)

	output, err = run(t, req, out, uniform.Clock)
	if err != nil {
		t.Fatal(err)
	}

	for _, want := range []string{
		"device: 2000-01-06 08:48:38 (no UTC offset", "shown:  result=2000-1-6 8:48:38",
		"behind this host", "rule:   not read: unexpected answer",
	} {
		if !strings.Contains(output, want) {
			t.Errorf("clock output lacks %q:\n%s", want, output)
		}
	}
}

// The Locales table of a camera set by date, as a 2.820 one came, has summer time from May 27 to October 30 of
// one year: the rule line names what differs from the last Sundays of March and October.
func TestDahuaClockComparesTheZoneAndSummerTime(t *testing.T) {
	t.Parallel()

	pages := map[string]string{
		dahuaTime: oldClock + "\r\n",
		dahuaConfig + "getConfig&name=NTP": "table.NTP.Address=192.0.2.254\r\ntable.NTP.Enable=true\r\n" +
			"table.NTP.TimeZone=1\r\n",
		dahuaConfig + "getConfig&name=Locales": "table.Locales.DSTEnable=true\r\ntable.Locales.DSTEnd.Day=30\r\n" +
			"table.Locales.DSTEnd.Hour=3\r\ntable.Locales.DSTEnd.Minute=0\r\ntable.Locales.DSTEnd.Month=10\r\n" +
			"table.Locales.DSTEnd.Week=0\r\ntable.Locales.DSTEnd.Year=2023\r\ntable.Locales.DSTStart.Day=27\r\n" +
			"table.Locales.DSTStart.Hour=2\r\ntable.Locales.DSTStart.Minute=0\r\n" +
			"table.Locales.DSTStart.Month=5\r\ntable.Locales.DSTStart.Week=0\r\n" +
			"table.Locales.DSTStart.Year=2023\r\n",
	}
	req, out := request(
		t,
		serverAddress(serve(t, digestCamera(pages), false)),
		Dahua,
		rightPassword,
		nil,
	)

	output, err := run(t, req, out, uniform.Clock)
	if err != nil {
		t.Fatal(err)
	}

	want := "\nrule:   not Central European time with its summer time: Locales.DSTStart.Month is 5, not 3; " +
		"Locales.DSTStart.Week is 0, not -1; Locales.DSTStart.Day is 27, not 0; Locales.DSTEnd.Week is 0, not -1; " +
		"Locales.DSTEnd.Day is 30, not 0\n"
	if !strings.Contains(output, want) {
		t.Fatalf("clock output lacks %q:\n%s", want, output)
	}
}

func TestHikvisionUptimeAndClock(t *testing.T) {
	t.Parallel()

	endpoint := serve(t, digestCamera(map[string]string{
		hikvisionInfo: `<?xml version="1.0" encoding="UTF-8"?>
<DeviceInfo version="2.0" xmlns="http://www.hikvision.com/ver20/XMLSchema">
<deviceName>Muelle 3</deviceName>
<model>DS-2CD2143G2-I</model>
<serialNumber>DS-2CD2143G2-I20230101AAWRJ00000000</serialNumber>
<firmwareVersion>V5.7.12</firmwareVersion>
</DeviceInfo>`,
		hikvisionTime: `<?xml version="1.0" encoding="UTF-8"?>
<Time version="2.0" xmlns="http://www.hikvision.com/ver20/XMLSchema">
<timeMode>NTP</timeMode>
<localTime>2026-12-05T21:17:28+01:00</localTime>
<timeZone>CST-1:00:00</timeZone>
</Time>`,
	}), false)

	req, out := request(t, serverAddress(endpoint), Hikvision, rightPassword, nil)

	output, err := run(t, req, out, uniform.Uptime)
	if err != nil {
		t.Fatal(err)
	}

	const system = "name: Muelle 3\nmodel: DS-2CD2143G2-I\nserial: DS-2CD2143G2-I20230101AAWRJ00000000\n" +
		"firmware: V5.7.12\n"
	if output != system {
		t.Fatalf("uptime output = %q", output)
	}

	req, out = request(t, serverAddress(endpoint), Hikvision, rightPassword, nil)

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
		camera := &fakeDigest{
			pages: map[string]string{path: map[string]string{
				Dahua: "type=IPC-TEST\r\n", Hikvision: "<DeviceInfo><model>DS-TEST</model></DeviceInfo>",
			}[family]},
			keepsClock: false, sets: nil, requests: 0, lock: sync.Mutex{},
		}
		endpoint := serve(t, camera, false)

		req, out := request(t, serverAddress(endpoint), family, rightPassword, nil)

		output, err := run(t, req, out, uniform.Check)
		if err != nil || output != "cam1 ("+family+"): web login as admin accepted\n" {
			t.Fatalf("%s check = %q, %v", family, output, err)
		}

		req, out = request(t, serverAddress(endpoint), family, "Wrong-Passw0rd", nil)
		before := camera.count()

		_, err = run(t, req, out, uniform.Check)
		// One request without credentials and one answering the challenge, never a second password attempt.
		if !errors.Is(err, errLogin) || camera.count()-before != 2 {
			t.Fatalf("%s check with a wrong password: %v after %d requests", family, err, camera.count()-before)
		}

		req, out = request(
			t,
			serverAddress(endpoint),
			family,
			rightPassword,
			map[string]any{uniform.ParamVia: uniform.ViaConsole},
		)

		_, err = run(t, req, out, uniform.Check)
		if !errors.Is(err, action.ErrUnsupported) {
			t.Fatalf("%s check via console: %v; want ErrUnsupported", family, err)
		}
	}
}

// fakeReolink is a Reolink camera answering its JSON API over HTTPS with one account; detail, when set, is
// how it refuses every login. It keeps the parameters of the settings, by command.
type fakeReolink struct {
	sets    map[string]string
	detail  string
	logouts int
	// tokenLogins counts the Login requests that carried a token, which a logged-out session no longer has.
	tokenLogins int
	lock        sync.Mutex
}

func newFakeReolink() *fakeReolink {
	return &fakeReolink{sets: map[string]string{}, detail: "", logouts: 0, tokenLogins: 0, lock: sync.Mutex{}}
}

func (f *fakeReolink) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	var commands []struct {
		Cmd   string
		Param json.RawMessage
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
		answer = f.login(command.Param, request.URL.Query().Has("token"))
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
	case command.Cmd == getTime:
		// As an RLC-820A 3.1 gives it, with its factory settings or those SetTime sent.
		answer = `[{"cmd":"GetTime","code":0,"value":{"Dst":` + f.set("SetTime", "Dst", `{"enable":0,"endHour":2,`+
			`"endMin":0,"endMon":10,"endSec":0,"endWeek":5,"endWeekday":0,"offset":1,"startHour":2,"startMin":0,`+
			`"startMon":3,"startSec":0,"startWeek":2,"startWeekday":0}`) + `,"Time":` + f.set("SetTime", "Time", `{"day":5,`+
			`"hour":21,"hourFmt":0,"isDst":0,"min":17,"mon":12,"sec":28,"timeFmt":"DD/MM/YYYY","timeZone":-3600,`+
			`"year":2026}`) + `}}]`
	case command.Cmd == getNTP:
		answer = `[{"cmd":"GetNtp","code":0,"value":{"Ntp":` + f.set("SetNtp", "Ntp",
			`{"enable":1,"interval":1440,"port":123,"server":"198.51.100.254"}`) + `}}]`
	case command.Cmd == "SetNtp" || command.Cmd == "SetTime":
		answer = f.keep(command.Cmd, command.Param)
	default:
		answer = refuse("not supported", -9)
	}

	_, _ = io.WriteString(writer, answer) //nolint:errcheck // Test server.
}

// set is what command sent under key, or factory before it.
func (f *fakeReolink) set(command, key, factory string) string {
	f.lock.Lock()
	defer f.lock.Unlock()

	var set map[string]json.RawMessage

	if decode([]byte(f.sets[command]), &set) == nil && len(set[key]) > 0 {
		return string(set[key])
	}

	return factory
}

// keep takes a setting and answers it was done.
func (f *fakeReolink) keep(command string, param json.RawMessage) string {
	f.lock.Lock()
	f.sets[command] = string(param)
	f.lock.Unlock()

	return `[{"cmd":"` + command + `","code":0,"value":{"rspCode":200}}]`
}

// login answers Login: a refusal with detail when set, else a token for admin and rightPassword only. It counts
// the logins that carry a token.
func (f *fakeReolink) login(param json.RawMessage, withToken bool) string {
	if withToken {
		f.lock.Lock()
		f.tokenLogins++
		f.lock.Unlock()
	}

	refuse := func(detail string) string {
		return `[{"cmd":"Login","code":1,"error":{"detail":"` + detail + `","rspCode":-7}}]`
	}

	var account struct {
		User struct{ UserName, Password string }
	}

	err := decode(param, &account)
	user := account.User

	switch {
	case err != nil:
		return refuse("bad request")
	case f.detail != "":
		return refuse(f.detail)
	case user.UserName == "admin" && user.Password == rightPassword:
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

	camera := newFakeReolink()
	endpoint := serve(t, camera, true)

	req, out := request(t, serverAddress(endpoint), Reolink, rightPassword, nil)
	trustServer(t, req, endpoint)

	output, err := run(t, req, out, uniform.Uptime)
	if err != nil {
		t.Fatal(err)
	}

	if output != "name: Patio\nmodel: RLC-510A\nserial: 00000000000000\nfirmware: v3.0.0.4867_2505072124\n" ||
		camera.count() != 1 {
		t.Fatalf("uptime output = %q after %d logouts", output, camera.count())
	}

	req, out = request(t, serverAddress(endpoint), Reolink, rightPassword, nil)
	trustServer(t, req, endpoint)

	output, err = run(t, req, out, uniform.Clock)
	if err != nil {
		t.Fatal(err)
	}

	// The rule comes from the same GetTime, without another login.
	rule := "\nrule:   not Central European time with its summer time: Dst.enable is 0, not 1; Dst.endHour is 2, " +
		"not 3; Dst.startWeek is 2, not 5\n"

	if !strings.Contains(output, "device: 2026-12-05 21:17:28 (no UTC offset") ||
		!strings.Contains(output, "shown:  GetTime 2026-12-05 21:17:28") || !strings.Contains(output, rule) ||
		camera.count() != 2 {
		t.Fatalf("clock output = %q after %d logouts", output, camera.count())
	}
}

func TestReolinkTellsARefusedPasswordFromALockout(t *testing.T) {
	t.Parallel()

	for detail, want := range map[string]error{"": errLogin, "Login has been locked": errBlocked} {
		camera := newFakeReolink()
		camera.detail = detail
		endpoint := serve(t, camera, true)

		req, out := request(t, serverAddress(endpoint), Reolink, "Wrong-Passw0rd", nil)
		trustServer(t, req, endpoint)

		_, err := run(t, req, out, uniform.Check)
		if !errors.Is(err, want) || camera.count() != 0 {
			t.Fatalf("detail %q: %v after %d logouts; want %v", detail, err, camera.count(), want)
		}
	}
}

// A camera may quote the login it does not read, and the start of the answer in the error may end in the password.
func TestReolinkNeverShowsPartOfThePassword(t *testing.T) {
	t.Parallel()

	const shown = 200

	half := len(rightPassword) / 2
	endpoint := serve(t, http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		http.Error(writer, strings.Repeat("-", shown-half)+rightPassword, http.StatusBadRequest)
	}), true)

	req, out := request(t, serverAddress(endpoint), Reolink, rightPassword, nil)
	trustServer(t, req, endpoint)

	_, err := run(t, req, out, uniform.Check)

	err = req.Masker.Error(err)
	if !errors.Is(err, errUnexpected) || strings.Contains(err.Error(), rightPassword[:half]) {
		t.Fatalf("check error = %v; want errUnexpected without any part of the password", err)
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

	endpoint := serve(t, digestCamera(nil), false)

	response, err := web.New(serverAddress(endpoint)).Get(t.Context(), hikvisionInfo)
	if err != nil {
		t.Fatalf("an answering camera: %v (refused: %t)", err, refused(err))
	}

	if response.Status != http.StatusUnauthorized {
		t.Fatalf("an answering camera answered %d", response.Status)
	}
}

// The settings time sends a Dahua camera, in the syntax of DAHUA HTTP API FOR IPC 1.40, and the tables it shows.
func TestDahuaTimeTakesNTPAndSummerTimeAndSetsTheClock(t *testing.T) {
	t.Parallel()
	// The camera echoes the exact second it received. Keep the host on that second during the readback.
	synctest.Test(t, dahuaTimeRoundTrip)
}

func dahuaTimeRoundTrip(t *testing.T) {
	t.Helper()

	camera := digestCamera(map[string]string{
		dahuaConfig + "getConfig&name=NTP": "table.NTP.Address=192.0.2.254\r\ntable.NTP.Enable=false\r\n" +
			"table.NTP.Port=123\r\ntable.NTP.TimeZone=1\r\ntable.NTP.UpdatePeriod=10\r\n",
		dahuaConfig + "getConfig&name=Locales": summerOff,
		dahuaTime:                              oldClock + "\r\n",
	})
	endpoint := serve(t, camera, false)

	req, out := request(t, serverAddress(endpoint), Dahua, rightPassword, nil)

	output, err := run(t, req, out, "time")
	if err != nil {
		t.Fatal(err)
	}

	server := testServer

	want := []string{
		dahuaConfig + "setConfig&NTP.Enable=true&NTP.Address=" + server + "&NTP.Port=123&NTP.TimeZone=1",
		dahuaConfig + "setConfig&Locales.DSTEnable=true&Locales.DSTStart.Month=3&Locales.DSTStart.Week=-1&" +
			"Locales.DSTStart.Day=0&Locales.DSTStart.Hour=2&Locales.DSTStart.Minute=0&Locales.DSTEnd.Month=10&" +
			"Locales.DSTEnd.Week=-1&Locales.DSTEnd.Day=0&Locales.DSTEnd.Hour=3&Locales.DSTEnd.Minute=0",
	}
	clockSet := regexp.MustCompile(`^` + regexp.QuoteMeta(dahuaSetTime) + `\d{4}-\d{1,2}-\d{1,2}%20\d\d:\d\d:\d\d$`)

	if len(camera.sets) != len(want)+1 || camera.sets[0] != want[0] || camera.sets[1] != want[1] ||
		!clockSet.MatchString(camera.sets[2]) {
		t.Fatalf("settings sent = %q;\nwant %q and then the clock", camera.sets, want)
	}

	for _, line := range []string{
		"cam1: before: NTP Address=192.0.2.254 Enable=false Port=123 TimeZone=1 UpdatePeriod=10\n",
		"cam1: before: Locales DSTEnable=false\n", "cam1: NTP from " + server + ", UTC+01:00 with summer time",
		"cam1: after: NTP ", "\ndrift:  none beyond the margin",
		"\nrule:   Central European time with its summer time\n",
	} {
		if !strings.Contains(output, line) {
			t.Errorf("time output lacks %q:\n%s", line, output)
		}
	}
}

// checkReolinkSetTime checks the SetTime that time sent: Central European summer time, the zone and the clock of
// this host, and the keys of GetTime it does not change.
func checkReolinkSetTime(t *testing.T, param string) {
	t.Helper()

	var sent struct {
		Dst  map[string]any
		Time struct {
			TimeFmt                                  string
			Year, Mon, Day, Hour, Min, Sec, TimeZone int
		}
	}

	err := decode([]byte(param), &sent)
	if err != nil {
		t.Fatal(err)
	}

	dst := `{"enable":1,"endHour":3,"endMin":0,"endMon":10,"endSec":0,"endWeek":5,"endWeekday":0,"offset":1,` +
		`"startHour":2,"startMin":0,"startMon":3,"startSec":0,"startWeek":5,"startWeekday":0}`

	got, err := json.Marshal(sent.Dst)
	if err != nil || string(got) != dst {
		t.Errorf("SetTime Dst = %s, %v; want %s", got, err, dst)
	}

	// The fake camera gives 2026-12-05 21:17:28; time sends this host's clock instead.
	at := sent.Time
	clock := time.Date(at.Year, time.Month(at.Mon), at.Day, at.Hour, at.Min, at.Sec, 0, uniform.HostZone())

	if at.TimeZone != reolinkZone || at.TimeFmt != "DD/MM/YYYY" || time.Since(clock).Abs() > time.Minute {
		t.Errorf("SetTime Time = %+v; want this host's clock on UTC+01:00, with timeFmt kept", at)
	}
}

// Reolink takes the settings back as GetNtp and GetTime gave them, with the keys netbrida does not change.
func TestReolinkTimeTakesNTPAndSummerTimeAndSetsTheClock(t *testing.T) {
	t.Parallel()
	// The camera echoes the exact second it received. Keep the host on that second during the readback.
	synctest.Test(t, reolinkTimeRoundTrip)
}

func reolinkTimeRoundTrip(t *testing.T) {
	t.Helper()

	camera := newFakeReolink()
	endpoint := serve(t, camera, true)

	req, out := request(t, serverAddress(endpoint), Reolink, rightPassword, nil)
	trustServer(t, req, endpoint)

	output, err := run(t, req, out, "time")
	if err != nil {
		t.Fatal(err)
	}

	server := testServer

	if want := `{"Ntp":{"enable":1,"interval":1440,"port":123,"server":"` + server + `"}}`; camera.sets["SetNtp"] != want {
		t.Errorf("SetNtp = %s; want %s", camera.sets["SetNtp"], want)
	}

	checkReolinkSetTime(t, camera.sets["SetTime"])

	for _, line := range []string{
		`cam1: before: Ntp {"enable":1,"interval":1440,"port":123,"server":"198.51.100.254"} timeZone -3600 Dst `,
		"cam1: NTP from " + server + ", UTC+01:00 with summer time",
		`cam1: after: Ntp {"enable":1,"interval":1440,"port":123,"server":"` + server + `"}`,
		"\ndrift:  none beyond the margin", "\nrule:   Central European time with its summer time\n",
	} {
		if !strings.Contains(output, line) {
			t.Errorf("time output lacks %q:\n%s", line, output)
		}
	}

	// One session to set the time and one to read the clock back, each logged out; the second logs in afresh,
	// without the token of the first.
	if camera.count() != 2 || camera.tokenLogins != 0 {
		t.Errorf("time logged out %d times, %d logins with a token; want 2 and 0", camera.count(),
			camera.tokenLogins)
	}
}

// A camera can accept a write and then report a stale or incomplete setting. Change just one successful
// response, keeping the real requests, authentication and logout of each fake.
type changedReply struct {
	command, from, to string
	number            int32
}

func (reply changedReply) serve(t *testing.T, camera http.Handler, secure bool) *httptest.Server {
	t.Helper()

	var count atomic.Int32

	t.Cleanup(func() {
		if count.Load() < reply.number {
			t.Errorf("never reached %s reply %d", reply.command, reply.number)
		}
	})

	return serve(t, http.HandlerFunc(func(writer http.ResponseWriter, req *http.Request) {
		query := req.URL.Query()
		if query.Get("cmd") != reply.command && query.Get("name") != reply.command {
			camera.ServeHTTP(writer, req)

			return
		}

		response := httptest.NewRecorder()
		camera.ServeHTTP(response, req)
		body := response.Body.String()

		if response.Code == http.StatusOK && count.Add(1) == reply.number {
			if !strings.Contains(body, reply.from) {
				t.Errorf("%s lacks %q", reply.command, reply.from)
			}

			body = strings.Replace(body, reply.from, reply.to, 1)
		}

		maps.Copy(writer.Header(), response.Header())
		writer.WriteHeader(response.Code)

		_, err := io.WriteString(writer, body)
		if err != nil {
			t.Error(err)
		}
	}), secure)
}

func TestDahuaTimeVerifiesNTP(t *testing.T) {
	t.Parallel()

	const table = "NTP"

	for _, reply := range []changedReply{
		{table, "Enable=true", "Enable=false", 2},
		{table, "Address=" + testServer, "Address=198.51.100.254", 2},
		{table, "Port=123", "Port=124", 2},
		{table, "Port=123", "Other=123", 2},
	} {
		t.Run(reply.to, func(t *testing.T) {
			t.Parallel()

			camera := digestCamera(map[string]string{
				dahuaConfig + "getConfig&name=NTP":     "table.NTP.Enable=false\r\n",
				dahuaConfig + "getConfig&name=Locales": summerOff,
			})
			endpoint := reply.serve(t, camera, false)
			req, out := request(t, serverAddress(endpoint), Dahua, rightPassword, nil)

			output, err := run(t, req, out, "time")
			if !errors.Is(err, errUnexpected) || !strings.Contains(err.Error(), table) ||
				!strings.Contains(output, reply.to) || strings.Contains(output, "clock set to") ||
				len(camera.sets) != 3 {
				t.Fatalf("time = %v after %d writes\n%s", err, len(camera.sets), output)
			}
		})
	}
}

func TestReolinkTimeVerifiesSettings(t *testing.T) {
	t.Parallel()

	for _, reply := range []changedReply{
		{getNTP, `"enable":1`, `"enable":0`, 2},
		{getNTP, testServer, "198.51.100.254", 2},
		{getNTP, `"port":123`, `"port":124`, 2},
		{getNTP, `"port"`, `"other"`, 2},
		{getTime, `"Dst"`, `"unread"`, 3},
		{getTime, `"timeZone":-3600`, `"timeZone":0`, 3},
		{getTime, `"endHour":3`, `"endHour":2`, 3},
	} {
		t.Run(reply.to, func(t *testing.T) {
			t.Parallel()

			camera := newFakeReolink()
			endpoint := reply.serve(t, camera, true)
			req, out := request(t, serverAddress(endpoint), Reolink, rightPassword, nil)
			trustServer(t, req, endpoint)

			output, err := run(t, req, out, "time")

			logouts := 1
			if reply.command == getTime {
				logouts++
			}

			if !errors.Is(err, errUnexpected) || !strings.Contains(output, "after: Ntp") ||
				strings.Contains(output, "clock set to") || len(camera.sets) != 2 || camera.count() != logouts {
				t.Fatalf("time = %v after %d writes and %d logouts\n%s", err, len(camera.sets), camera.count(), output)
			}
		})
	}
}

func TestReolinkTimeNeedsTheOriginalSettings(t *testing.T) {
	t.Parallel()

	const missing = `"missing"`

	for _, reply := range []changedReply{
		{getNTP, `"Ntp"`, missing, 1},
		{getTime, `"Dst"`, missing, 1},
		{getTime, `"Time"`, missing, 1},
	} {
		t.Run(reply.from, func(t *testing.T) {
			t.Parallel()

			camera := newFakeReolink()
			endpoint := reply.serve(t, camera, true)
			req, out := request(t, serverAddress(endpoint), Reolink, rightPassword, nil)
			trustServer(t, req, endpoint)

			output, err := run(t, req, out, "time")
			if !errors.Is(err, errUnexpected) || len(camera.sets) != 0 || camera.count() != 1 {
				t.Fatalf("time = %v after %d writes and %d logouts\n%s", err, len(camera.sets), camera.count(), output)
			}
		})
	}
}

// A camera answers OK and keeps the clock it had.
func TestTimeFailsWhenTheCameraKeepsItsClock(t *testing.T) {
	t.Parallel()

	camera := digestCamera(map[string]string{
		dahuaConfig + "getConfig&name=NTP":     "table.NTP.Enable=false\r\n",
		dahuaConfig + "getConfig&name=Locales": summerOff,
		dahuaTime:                              oldClock + "\r\n",
	})
	camera.keepsClock = true

	req, out := request(t, serverAddress(serve(t, camera, false)), Dahua, rightPassword, nil)

	output, err := run(t, req, out, "time")
	if !errors.Is(err, errUnexpected) || !strings.Contains(output, "shown:  "+oldClock) ||
		strings.Contains(output, "clock set to") {
		t.Fatalf("time of a camera that keeps its clock = %v\n%s", err, output)
	}
}

// An address may name the port of the HTTPS web, as behind a port forward.
func TestCheckAtAnHTTPSPort(t *testing.T) {
	t.Parallel()

	pages := map[string]string{hikvisionInfo: "<DeviceInfo><model>A</model></DeviceInfo>"}
	endpoint := serve(t, digestCamera(pages), true)
	req, out := request(t, serverAddress(endpoint), Hikvision, rightPassword, nil)
	trustServer(t, req, endpoint)

	_, err := run(t, req, out, uniform.Check)
	if err != nil {
		t.Fatal(err)
	}

	// Without the certificate, the error says why HTTPS did not do either.
	req, out = request(t, serverAddress(endpoint), Hikvision, rightPassword, nil)

	_, err = run(t, req, out, uniform.Check)
	if err == nil || !strings.Contains(err.Error(), "certificate") {
		t.Fatalf("check without its certificate = %v", err)
	}
}

func TestReolinkCancelledWorkStillLogsOut(t *testing.T) {
	t.Parallel()

	fake := newFakeReolink()
	endpoint := serve(t, fake, true)
	req, _ := request(t, serverAddress(endpoint), Reolink, rightPassword, nil)
	trustServer(t, req, endpoint)

	ctx, cancel := context.WithCancel(t.Context())
	client := new(reolink)
	client.req = req

	err := client.with(ctx, func() error {
		cancel()

		return ctx.Err()
	})
	if !errors.Is(err, context.Canceled) || fake.count() != 1 {
		t.Fatalf("cancelled run: %d logouts, error %v", fake.count(), err)
	}
}

// The address of the camera now belongs to something that answers every path and asks for no login.
func TestCheckNeedsACamera(t *testing.T) {
	t.Parallel()

	for _, family := range []string{Dahua, Hikvision} {
		server := serve(t, http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
			http.Error(writer, "<html><body>Welcome</body></html>", http.StatusOK)
		}), false)

		for _, name := range []string{uniform.Check, uniform.Uptime} {
			req, out := request(t, serverAddress(server), family, "Wrong-Passw0rd", nil)

			output, err := run(t, req, out, name)
			if !errors.Is(err, errUnexpected) || output != "" {
				t.Errorf("%s %s of a web that is no camera = %q, %v", family, name, output, err)
			}
		}
	}
}
