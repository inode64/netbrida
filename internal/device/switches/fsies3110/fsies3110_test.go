package fsies3110_test

import (
	"encoding/base64"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/inode64/netbrida/internal/device/switches"
	"github.com/inode64/netbrida/internal/device/switches/fsies3110"
	"github.com/inode64/netbrida/internal/secret"
	"github.com/inode64/netbrida/internal/transport/web"
)

// runningConfig is what the fake downloads; it starts as the startup configuration too.
const runningConfig = "hostname core\r\nend\r\n"

// fake is an IES3110 web that accepts admin with Secret123 when the browser cookies are right.
type fake struct {
	forms    map[string]url.Values
	logout   url.Values
	startup  string
	password string
	status   int
	mu       sync.Mutex
	// cut makes the page after the login shorter than it says.
	cut bool
}

func (f *fake) record(request *http.Request) {
	_ = request.ParseForm() //nolint:errcheck // A bad form fails the assertions.

	f.mu.Lock()
	defer f.mu.Unlock()

	f.forms[request.URL.Path] = request.PostForm
}

func (f *fake) form(path string) url.Values {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.forms[path]
}

// cookies reports whether the request carries deviceid and matching seid and sesslid.
func (f *fake) cookies(request *http.Request) bool {
	deviceID, err := request.Cookie("deviceid")
	if err != nil {
		return false
	}

	seid, seidErr := request.Cookie("seid")
	if seidErr != nil {
		return false
	}

	sesslid, sesslidErr := request.Cookie("sesslid")
	if sesslidErr != nil {
		return false
	}

	want := url.QueryEscape(base64.StdEncoding.EncodeToString([]byte("admin:" + f.password)))

	return seid.Value == sesslid.Value && deviceID.Value == want
}

func (f *fake) start(t *testing.T) string {
	t.Helper()

	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(writer http.ResponseWriter, _ *http.Request) {
		page := []byte(`<script src="lib/deviceid.js"></script><form action="/config/login"></form>`)
		_, _ = writer.Write(page) //nolint:errcheck // Test server.
	})
	mux.HandleFunc("/config/login", func(writer http.ResponseWriter, request *http.Request) {
		f.record(request)

		if f.status != 0 {
			writer.WriteHeader(f.status)

			return
		}

		form := f.form(request.URL.Path)
		if !f.cookies(request) || form.Get("username") != "admin" || form.Get("password") != f.password {
			_, _ = writer.Write([]byte("<form>login</form>")) //nolint:errcheck // Test server.

			return
		}

		http.Redirect(writer, request, "/main.htm", http.StatusFound)
	})
	mux.HandleFunc("/main.htm", func(writer http.ResponseWriter, _ *http.Request) {
		if f.cut {
			writer.Header().Set("Content-Length", "1000") // More than what comes before the cut.
		}

		page := []byte(`<frame id="mainFrame" name="main" src="sys.htm">`)
		_, _ = writer.Write(page) //nolint:errcheck // Test server.
	})
	mux.HandleFunc("/stat/users", func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = writer.Write([]byte("2|1,admin,15|2,op%20user,5")) //nolint:errcheck // Test server.
	})
	mux.HandleFunc("/config/user_config", func(writer http.ResponseWriter, request *http.Request) {
		f.record(request)
		http.Redirect(writer, request, "/users.htm", http.StatusFound)
	})
	mux.HandleFunc("/config/icfg_conf_download", func(writer http.ResponseWriter, request *http.Request) {
		f.record(request)

		f.mu.Lock()
		startup := f.startup
		f.mu.Unlock()

		config := runningConfig
		if request.PostFormValue("file_name") == "startup-config" {
			config = startup
		}

		_, _ = writer.Write([]byte(config)) //nolint:errcheck // Test server.
	})
	mux.HandleFunc("/config/icfg_conf_save", func(_ http.ResponseWriter, request *http.Request) { f.record(request) })
	mux.HandleFunc("/stat/logout", func(_ http.ResponseWriter, request *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()

		f.logout = request.URL.Query()
	})

	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)

	return strings.TrimPrefix(server.URL, "http://")
}

func newFake() *fake {
	return &fake{
		forms: map[string]url.Values{}, logout: nil, startup: runningConfig, password: "Secret123",
		status: 0, mu: sync.Mutex{}, cut: false,
	}
}

func TestLoginChangeSaveLogout(t *testing.T) {
	t.Parallel()

	device := newFake()
	host := device.start(t)

	session, err := fsies3110.Family().Login(t.Context(), web.New(host), "admin", "Secret123")
	if err != nil {
		t.Fatalf("Login() error = %v", err)
	}

	if session.Token() != base64.StdEncoding.EncodeToString([]byte("admin:Secret123")) {
		t.Fatalf("Token() = %q; want the deviceid value", session.Token())
	}

	err = session.ChangePassword(t.Context(), secret.NewMasker(io.Discard), "admin", "Secret123", "N3wPass")
	if err != nil {
		t.Fatalf("ChangePassword() error = %v", err)
	}

	change := device.form("/config/user_config")
	if change.Get("user") != "1" || change.Get("priv_level") != "15" || change.Get("password1") != "N3wPass" ||
		change.Get("password2") != "N3wPass" {
		t.Fatalf("change form = %v", change)
	}

	err = session.Save(t.Context())
	if err != nil {
		t.Fatalf("Save() error = %v", err)
	}

	err = session.Logout(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	device.mu.Lock()
	defer device.mu.Unlock()

	if device.logout.Get("type") != "0" || device.logout.Get("sessid") == "" {
		t.Fatalf("logout query = %v", device.logout)
	}
}

func TestSaveDetectsAMismatch(t *testing.T) {
	t.Parallel()

	device := newFake()
	device.startup = "hostname old\r\nend\r\n"
	host := device.start(t)

	session, err := fsies3110.Family().Login(t.Context(), web.New(host), "admin", "Secret123")
	if err != nil {
		t.Fatal(err)
	}

	err = session.Save(t.Context())
	if !errors.Is(err, switches.ErrUnexpected) {
		t.Fatalf("Save() error = %v; want a mismatch", err)
	}
}

func TestALoginCutAfterItsGrantLogsOut(t *testing.T) {
	t.Parallel()

	device := newFake()
	device.cut = true

	_, err := fsies3110.Family().Login(t.Context(), web.New(device.start(t)), "admin", device.password)

	device.mu.Lock()
	defer device.mu.Unlock()

	if err == nil || errors.Is(err, switches.ErrLogin) || device.logout.Get("sessid") == "" {
		t.Fatalf("Login() = %v, logout %v; want the cut answer and a logout", err, device.logout)
	}
}

func TestLoginRefusedAndBlocked(t *testing.T) {
	t.Parallel()

	host := newFake().start(t)

	_, err := fsies3110.Family().Login(t.Context(), web.New(host), "admin", "wrong")
	if !errors.Is(err, switches.ErrLogin) {
		t.Fatalf("Login(wrong) error = %v; want ErrLogin", err)
	}

	busy := newFake()
	busy.status = http.StatusTooManyRequests
	host = busy.start(t)

	_, err = fsies3110.Family().Login(t.Context(), web.New(host), "admin", "Secret123")
	if !errors.Is(err, switches.ErrBlocked) {
		t.Fatalf("Login() on HTTP 429 error = %v; want ErrBlocked", err)
	}
}

func TestUserParsesTheTable(t *testing.T) {
	t.Parallel()

	userID, level, err := fsies3110.User("2|1,admin,15|2,op%20user,5", "op user")
	if err != nil || userID != "2" || level != "5" {
		t.Fatalf("User() = %q, %q, %v", userID, level, err)
	}

	_, _, err = fsies3110.User("1|x,admin,15", "admin")
	if !errors.Is(err, switches.ErrUnexpected) {
		t.Fatalf("User() with a bad id error = %v", err)
	}
}
