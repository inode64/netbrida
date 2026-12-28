package dgs1210_test

import (
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/switches"
	"github.com/inode64/netbrida/internal/device/switches/dgs1210"
)

const (
	loginGambit = "A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1A1"
	formGambit  = "F2F2F2F2F2F2F2F2F2F2F2F2F2F2F2F2F2F2F2F2"
	// formLimit bounds the uploads the fake reads.
	formLimit = 1 << 20
)

// fakeSwitch answers like the web of a DGS-1210: RSA-encrypted login, a Gambit per session and per form.
type fakeSwitch struct {
	key          *rsa.PrivateKey
	forms        map[string][]url.Values
	reboot       func()
	password     string
	snmp         string
	bootConfig   string
	portSettings string
	restored     []byte
	security     securityState
	full         bool
	logouts      int
	saves        int
	mu           sync.Mutex
}

func newFakeSwitch(t *testing.T, password string) (*fakeSwitch, *httptest.Server) {
	t.Helper()

	fake := newFake(t, password)
	server := httptest.NewServer(http.HandlerFunc(fake.serve))
	t.Cleanup(server.Close)

	return fake, server
}

func newFake(t *testing.T, password string) *fakeSwitch {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 1024) //nolint:gosec // A throwaway test key; size only costs time.
	if err != nil {
		t.Fatal(err)
	}

	return &fakeSwitch{
		key:          key,
		forms:        map[string][]url.Values{},
		reboot:       nil,
		password:     password,
		snmp:         "1",
		bootConfig:   "1",
		portSettings: portSettingScript + "var PORT_CAPABILITY_ADVERTISE_STATE = [['1',' 10_full 100_full ']];",
		restored:     nil,
		security:     newSecurityState(),
		full:         false,
		logouts:      0,
		saves:        0,
		mu:           sync.Mutex{},
	}
}

func (f *fakeSwitch) serve(writer http.ResponseWriter, request *http.Request) {
	// A bad form simply fails the checks of the test.
	if strings.HasPrefix(request.Header.Get("Content-Type"), "multipart/form-data") {
		request.Body = http.MaxBytesReader(writer, request.Body, formLimit)
		// gosec cannot see the MaxBytesReader above: its taint engine follows the request, not its body.
		_ = request.ParseMultipartForm(formLimit) //nolint:errcheck,gosec // See above.
	} else {
		_ = request.ParseForm() //nolint:errcheck // See above.
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	// The answers are fixtures chosen by path, never request data echoed back.
	_, _ = writer.Write([]byte(f.answer(request))) //nolint:errcheck,gosec // A test server answering a test.
}

func (f *fakeSwitch) answer(request *http.Request) string {
	gambit := request.URL.Query().Get("Gambit")

	switch {
	case request.URL.Path == "/":
		return `<input type="hidden" name="encryptedpw">`
	case request.URL.Path == "/Encrypt.js":
		return f.publicKeyScript()
	case request.URL.Path == "/homepage.htm":
		return f.homepage(request)
	case gambit != loginGambit && gambit != formGambit && request.PostFormValue("Gambit") != formGambit:
		return "session expired"
	case request.Method == http.MethodPost:
		return f.post(request)
	case strings.HasPrefix(request.URL.Path, "/iss/") && strings.HasSuffix(request.URL.Path, ".htm"):
		return `<form><input type="hidden" name="Gambit" value="` + formGambit + `"></form>`
	}

	return f.script(strings.TrimPrefix(request.URL.Path, "/iss/specific/"))
}

// script answers the data scripts, with values as a DGS-1210-20 has them.
func (f *fakeSwitch) script(name string) string {
	switch name {
	case "Multi_Image.js":
		return "var Multi_Image = ['*c1','6.33.004'];\nvar Multi_Image2 = ['2','6.32.008'];\n" +
			"var Boot_Up_Image = 1;\nvar Boot_Up_Config = " + f.bootConfig + ";\n"
	case "PortSetting.js":
		return f.portSettings
	case "PortDescSetting.js":
		return portDescriptionScript
	case "Device.js":
		return deviceScript
	case "Sys.js":
		// As the web writes the descriptions of the ports.
		return strings.Replace(systemScript, "sw-test", strings.ReplaceAll(f.security.name, " ", "&nbsp;"), 1)
	case "SNMP_GlobalState.js":
		return "var SNMP_GlobalState = '" + f.snmp + "';\n"
	case "SNMP_Trap.js":
		return trapScript
	case "FWstatus.js":
		return "var fw_status=2;\nvar rate_of_fw_progress=0;\nvar cfg_status=0;\nvar appendGambit='" +
			formGambit + "';\n"
	}

	return f.security.script(name)
}

// post records the form and answers the handlers the functions use.
func (f *fakeSwitch) post(request *http.Request) string {
	f.forms[request.URL.Path] = append(f.forms[request.URL.Path], request.PostForm)

	switch request.URL.Path {
	case "/iss/specific/PortSetting.js":
		if request.PostFormValue(fieldPortFrom) == "00" && request.PostFormValue(fieldPortTo) == "00" {
			if request.PostFormValue("speed") == "6" {
				f.portSettings = strings.Replace(f.portSettings, "['1','0','5'", "['1','0','6'", 1)
			} else {
				f.portSettings = strings.Replace(f.portSettings, "['1','0','6'", "['1','0','5'", 1)
			}
		}
	case "/iss/specific/Password.js":
		if request.PostFormValue("old_pass") == f.password {
			f.password = request.PostFormValue("new_pass")

			return "ok"
		}
	case "/iss/specific/SaveConfig.js":
		if request.PostFormValue("SaveConfigID") == f.bootConfig {
			f.saves++

			return "The configuration is saved successfully"
		}
	case "/iss/specific/SNMP_Trap.js":
		f.snmp = request.PostFormValue("enabled_flag")
	case "/iss/Backup.htm":
		return f.upload(request)
	default:
		f.security.post(request)
	}

	return ""
}

func (f *fakeSwitch) upload(request *http.Request) string {
	file, _, err := request.FormFile("web_upload")
	if err != nil {
		return "Invalid file"
	}

	defer file.Close() //nolint:errcheck // Read-only.

	f.restored, err = io.ReadAll(file)
	if err != nil || f.reboot == nil {
		return "Invalid file"
	}

	f.reboot()

	return "<html>restoring</html>"
}

// state reads what the switch saw; the lock orders it after the handler, which the race detector cannot
// learn from the TCP exchange.
func (f *fakeSwitch) state() (int, int, string) {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.logouts, f.saves, f.password
}

// posted returns the forms posted to path.
func (f *fakeSwitch) posted(path string) []url.Values {
	f.mu.Lock()
	defer f.mu.Unlock()

	return slices.Clone(f.forms[path])
}

func (f *fakeSwitch) fill() {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.full = true
}

func (f *fakeSwitch) publicKeyScript() string {
	der, _ := x509.MarshalPKIXPublicKey(&f.key.PublicKey) //nolint:errcheck // An RSA key always marshals.
	encoded := base64.StdEncoding.EncodeToString(der)

	var lines []string
	for len(encoded) > 64 {
		lines, encoded = append(lines, encoded[:64]), encoded[64:]
	}

	lines = append(lines, encoded)

	// The key as the switch serves it: a PEM block continued across string lines.
	return "var pubkey = '-----BEGIN PUBLIC KEY-----\\\n" + strings.Join(lines, "\\\n") +
		"\\\n-----END PUBLIC KEY-----';\n"
}

func (f *fakeSwitch) homepage(request *http.Request) string {
	if request.PostFormValue("BrowsingPage") == "logout" {
		if request.PostFormValue("Gambit") == loginGambit {
			f.logouts++
		}

		return ""
	}

	if f.full {
		return "Maximum number of sessions reached"
	}

	if f.decrypt(request.PostFormValue("pelican_ecryp")) == "admin" &&
		f.decrypt(request.PostFormValue("pinkpanther_ecryp")) == f.password {
		return `<form><input type="hidden" name="Gambit" value="` + loginGambit + `"></form>`
	}

	return `<input name="encryptedpw">`
}

func (f *fakeSwitch) decrypt(text string) string {
	data, err := base64.StdEncoding.DecodeString(text)
	if err != nil {
		return ""
	}

	plain, err := rsa.DecryptPKCS1v15(nil, f.key, data) //nolint:staticcheck // What the switch does.
	if err != nil {
		return ""
	}

	return string(plain)
}

func writePrivate(t *testing.T, path, text string) {
	t.Helper()

	err := os.WriteFile(path, []byte(text), 0o600)
	if err != nil {
		t.Fatal(err)
	}
}

// setup writes a configuration with one DGS-1210 at host, whose password is Current1, and returns it with
// the catalog.
func setup(t *testing.T, host string) (*config.Config, *action.Catalog) {
	t.Helper()

	dir := t.TempDir()
	writePrivate(t, filepath.Join(dir, "current"), "Current1\n")

	path := filepath.Join(dir, "netbrida.yaml")
	writePrivate(t, path, "# Test network\nglobal:\n  user: admin\n  password_file: "+filepath.Join(dir, "current")+
		"\n  backups: "+filepath.Join(dir, "backups")+"\ndevices:\n  sw1:\n    address: "+host+
		"\n    type: switch\n    family: dlink-dgs1210  # pinned\n")

	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}

	set := switches.NewSet(dgs1210.Family())

	catalog, err := action.NewCatalog([]action.Kind{set.Kind()}, slices.Concat(set.Specs(), dgs1210.Specs()))
	if err != nil {
		t.Fatal(err)
	}

	return cfg, catalog
}

func hostOf(server *httptest.Server) string { return strings.TrimPrefix(server.URL, "http://") }

func run(t *testing.T, cfg *config.Config, catalog *action.Catalog, function string, args action.Args) (string, error) {
	t.Helper()

	var out bytes.Buffer

	err := catalog.Run(t.Context(), &action.Invocation{
		Progress: nil, Access: nil, Config: cfg, Out: &out, Args: args, Device: "sw1", Function: function,
		Limit: config.LevelAdmin,
	})

	return out.String(), err
}

func TestCheckLogsInAndOut(t *testing.T) {
	t.Parallel()

	fake, server := newFakeSwitch(t, "Current1")
	cfg, catalog := setup(t, hostOf(server))

	output, err := run(t, cfg, catalog, "check", action.NewArgs())

	logouts, _, _ := fake.state()
	if err != nil || !strings.Contains(output, "login as admin accepted") || logouts != 1 {
		t.Fatalf("check = %q, %v; logouts %d", output, err, logouts)
	}

	fake.fill()

	_, err = run(t, cfg, catalog, "check", action.NewArgs())
	if !errors.Is(err, switches.ErrBlocked) {
		t.Fatalf("check with full sessions error = %v; want ErrBlocked", err)
	}
}

// Without a community, security would add an empty one and delete the others, so it stops before it
// connects.
func TestSecurityNeedsTheCommunityBeforeConnecting(t *testing.T) {
	t.Parallel()

	var requests atomic.Int32

	server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { requests.Add(1) }))
	t.Cleanup(server.Close)

	cfg, catalog := setup(t, hostOf(server))
	// The rest of what security needs is there: this host first in the management list.
	cfg.Global.Server = "127.0.0.1"
	cfg.Global.Management = []string{"127.0.0.1"}

	_, err := run(t, cfg, catalog, "security", action.NewArgs())
	if !errors.Is(err, action.ErrNoCommunity) || requests.Load() != 0 {
		t.Fatalf("security without community error = %v after %d requests; want ErrNoCommunity and none",
			err, requests.Load())
	}
}

func TestCheckReportsRefusedPassword(t *testing.T) {
	t.Parallel()

	_, server := newFakeSwitch(t, "Other1")
	cfg, catalog := setup(t, hostOf(server))

	_, err := run(t, cfg, catalog, "check", action.NewArgs())
	if !errors.Is(err, switches.ErrLogin) {
		t.Fatalf("check error = %v; want ErrLogin", err)
	}
}

func TestPasswordChangesChecksRecordsAndSaves(t *testing.T) {
	t.Parallel()

	fake, server := newFakeSwitch(t, "Current1")
	cfg, catalog := setup(t, hostOf(server))
	next := filepath.Join(t.TempDir(), "next")

	args := action.NewArgs()
	args.Set("new_password_file", next)

	output, err := run(t, cfg, catalog, "password", args)
	if err != nil {
		t.Fatalf("password: %v\n%s", err, output)
	}

	generated, err := os.ReadFile(next) //nolint:gosec // The test's own file.
	if err != nil {
		t.Fatal(err)
	}

	newPassword := strings.TrimSpace(string(generated))

	_, saves, password := fake.state()
	if password != newPassword || saves != 1 || strings.Contains(output, newPassword) {
		t.Fatalf("switch password changed %v, saves %d, output %q", password == newPassword, saves, output)
	}

	recorded, err := config.Load(cfg.Path)
	if err != nil {
		t.Fatal(err)
	}

	text, err := os.ReadFile(cfg.Path)
	if err != nil {
		t.Fatal(err)
	}

	device, err := recorded.Device("sw1")
	if err != nil {
		t.Fatal(err)
	}

	if device.Credentials.PasswordFile != next || !strings.Contains(string(text), "# pinned") {
		t.Fatalf("configuration after the change:\n%s", text)
	}

	_, err = os.Stat(next + ".pending")
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("pending file left behind: %v", err)
	}

	// A second run finds the new password already in place and changes nothing.
	output, err = run(t, recorded, catalog, "password", args)

	_, saves, _ = fake.state()
	if err != nil || !strings.Contains(output, "already had the new password") || saves != 2 {
		t.Fatalf("second run = %q, %v, saves %d", output, err, saves)
	}
}

// A web server may quote the form it refuses, and the start of the answer in the error may end in a password.
func TestPasswordNeverShowsPartOfOneWhenRefused(t *testing.T) {
	t.Parallel()

	const (
		next   = "NewSecret456"
		shown  = 160
		refuse = "/iss/specific/Password.js"
	)

	fake := newFake(t, "Current1")
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path != refuse {
			fake.serve(writer, request)

			return
		}

		http.Error(writer, strings.Repeat("-", shown-len(next)/2)+next, http.StatusBadRequest)
	}))
	t.Cleanup(server.Close)

	cfg, catalog := setup(t, hostOf(server))
	file := filepath.Join(t.TempDir(), "next")
	writePrivate(t, file, next+"\n")

	args := action.NewArgs()
	args.Set("new_password_file", file)

	_, err := run(t, cfg, catalog, "password", args)
	if !errors.Is(err, switches.ErrUnexpected) || strings.Contains(err.Error(), next[:len(next)/2]) {
		t.Fatalf("password error = %v; want ErrUnexpected without any part of the password", err)
	}
}

// Pages carry a Gambit of their own besides the session one; web hides both.
func TestWebHidesPageTokens(t *testing.T) {
	t.Parallel()

	_, server := newFakeSwitch(t, "Current1")
	cfg, catalog := setup(t, hostOf(server))

	args := action.NewArgs()
	args.Set("paths", []string{"/iss/Backup.htm?Gambit=TOKEN"})

	output, err := run(t, cfg, catalog, "web", args)
	if err != nil || strings.Contains(output, formGambit) || strings.Contains(output, loginGambit) ||
		!strings.Contains(output, `value="<TOKEN>"`) {
		t.Fatalf("web = %q, %v", output, err)
	}
}
