package fss3900_test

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
	"github.com/inode64/netbrida/internal/device/switches/fss3900"
	"github.com/inode64/netbrida/internal/secret"
	"github.com/inode64/netbrida/internal/transport/web"
)

const token = "7c1e9a"

const users = `ids[0]="guest";ids[1]="admin";passGroup[1]="pass-grp";authenGroup[1]="authen-grp";`

// fake is an FS S3900 web that accepts admin with Secret123 after failures earlier failed logins.
type fake struct {
	forms        map[string]url.Values
	reboot       func()
	failures     string
	startup      string
	uploadName   string
	portStates   []string
	descriptions []string
	uploaded     []byte
	saveOK       bool
	ended        bool
	saves        int
	mu           sync.Mutex
}

// record keeps the form of the request and reports whether it carries the session cookie.
func (f *fake) record(request *http.Request) bool {
	var err error

	if strings.HasPrefix(request.Header.Get("Content-Type"), "multipart/form-data") {
		request.Body = http.MaxBytesReader(nil, request.Body, formLimit)
		// gosec cannot see the MaxBytesReader above: its taint engine follows the request, not its body.
		err = request.ParseMultipartForm(formLimit) //nolint:gosec // See above.
	} else {
		err = request.ParseForm()
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	f.forms[request.URL.Path] = request.PostForm

	cookie, cookieErr := request.Cookie("token")
	if err != nil || cookieErr != nil {
		return false
	}

	return cookie.Value == token
}

func (f *fake) form(path string) url.Values {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.forms[path]
}

func (f *fake) start(t *testing.T) string {
	t.Helper()

	server := httptest.NewServer(f.handler())
	t.Cleanup(server.Close)

	return strings.TrimPrefix(server.URL, "http://")
}

func (f *fake) handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{$}", func(writer http.ResponseWriter, _ *http.Request) {
		page := []byte(`<form name="UsernamePassword" action="login.asp"></form>`)
		_, _ = writer.Write(page) //nolint:errcheck // Test server.
	})
	mux.HandleFunc("/login.asp", func(writer http.ResponseWriter, _ *http.Request) {
		page := []byte(`<script>var login_num="` + f.failures + `";</script>`)
		_, _ = writer.Write(page) //nolint:errcheck // Test server.
	})
	mux.HandleFunc("/LoginNamePass", func(writer http.ResponseWriter, request *http.Request) {
		f.record(request)

		form := f.form(request.URL.Path)
		if form.Get("username") != "admin" || form.Get("password") != "Secret123" {
			_, _ = writer.Write([]byte("<form>login</form>")) //nolint:errcheck // Test server.

			return
		}

		cookie := new(http.Cookie) //nolint:gosec // A test session cookie.
		cookie.Name, cookie.Value, cookie.Path = "token", token, "/"
		http.SetCookie(writer, cookie)
		_, _ = writer.Write([]byte("<frameset><frame src=logo.asp></frameset>")) //nolint:errcheck // Test server.
	})
	mux.HandleFunc("/um.asp", func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = writer.Write([]byte(users)) //nolint:errcheck // Test server.
	})
	mux.HandleFunc("/goform/WebAdminConfig", func(writer http.ResponseWriter, request *http.Request) {
		if !f.record(request) {
			writer.WriteHeader(http.StatusForbidden)
		}
	})
	mux.HandleFunc("/goform/saveall", f.save)
	mux.HandleFunc("/goform/LogoutForm", func(_ http.ResponseWriter, request *http.Request) { f.record(request) })
	f.functions(mux)

	return mux
}

func (f *fake) save(writer http.ResponseWriter, request *http.Request) {
	f.record(request)

	f.mu.Lock()
	defer f.mu.Unlock()

	if f.ended {
		http.Redirect(writer, request, "/login.asp", http.StatusFound)

		return
	}

	if f.saveOK {
		f.saves++

		return
	}

	writer.WriteHeader(http.StatusInternalServerError)
	_, _ = writer.Write([]byte(`<script>alert("Flash busy")</script>`)) //nolint:errcheck // Test server.
}

func newFake(failures string) *fake {
	return &fake{
		forms:        map[string]url.Values{},
		reboot:       nil,
		failures:     failures,
		startup:      "!\nhostname sw-test\n!\nend\n",
		uploadName:   "",
		portStates:   []string{"up", "up", "down"},
		descriptions: []string{"Uplink    ", "Printer    ", ""},
		uploaded:     nil,
		saveOK:       false,
		ended:        false,
		saves:        0,
		mu:           sync.Mutex{},
	}
}

func TestLoginChangeSaveLogout(t *testing.T) {
	t.Parallel()

	device := newFake("0")
	host := device.start(t)

	session, err := fss3900.Family().Login(t.Context(), web.New(host), "admin", "Secret123")
	if err != nil {
		t.Fatalf("Login() error = %v", err)
	}

	if session.Token() != token {
		t.Fatalf("Token() = %q; want the session cookie", session.Token())
	}

	err = session.ChangePassword(t.Context(), secret.NewMasker(io.Discard), "admin", "Secret123", "N3wPass")
	if err != nil {
		t.Fatalf("ChangePassword() error = %v", err)
	}

	encoded := base64.StdEncoding.EncodeToString([]byte("N3wPass"))

	change := device.form("/goform/WebAdminConfig")
	if change.Get("Passwd1") != encoded || change.Get("Passwd2") != encoded || change.Get("passName") != "pass-grp" ||
		change.Get("authenName") != "authen-grp" || change.Get("authorName") != "" || change.Get("Action") != "modify" {
		t.Fatalf("change form = %v", change)
	}

	err = session.Save(t.Context())
	if err == nil || !strings.Contains(err.Error(), `alert("Flash busy")`) {
		t.Fatalf("Save() error = %v; want the page alert", err)
	}

	err = session.Logout(t.Context())
	if err != nil || device.form("/goform/LogoutForm") == nil {
		t.Fatalf("Logout() error = %v", err)
	}
}

// An S3900-24F4S-R sends what it is asked without a session, or with one that ended, to its login page.
func TestSaveFailsWhenTheSessionEnded(t *testing.T) {
	t.Parallel()

	device := newFake("0")
	device.saveOK, device.ended = true, true
	host := device.start(t)

	session, err := fss3900.Family().Login(t.Context(), web.New(host), "admin", "Secret123")
	if err != nil {
		t.Fatal(err)
	}

	err = session.Save(t.Context())
	if !errors.Is(err, switches.ErrUnexpected) || device.saves != 0 {
		t.Fatalf("Save() error = %v with %d saves; want the session that ended", err, device.saves)
	}
}

func TestALoginCutAfterItsGrantLogsOut(t *testing.T) {
	t.Parallel()

	device := newFake("0")
	whole := device.handler()
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path == "/LoginNamePass" {
			writer.Header().Set("Content-Length", "1000") // More than what comes before the cut.
		}

		whole.ServeHTTP(writer, request)
	}))
	t.Cleanup(server.Close)

	_, err := fss3900.Family().
		Login(t.Context(), web.New(strings.TrimPrefix(server.URL, "http://")), "admin", "Secret123")
	if err == nil || errors.Is(err, switches.ErrLogin) || device.form("/goform/LogoutForm") == nil {
		t.Fatalf("Login() = %v, logged out %t; want the cut answer and a logout", err,
			device.form("/goform/LogoutForm") != nil)
	}
}

func TestLoginRefusedAndLockoutGuard(t *testing.T) {
	t.Parallel()

	device := newFake("3")
	host := device.start(t)

	_, err := fss3900.Family().Login(t.Context(), web.New(host), "admin", "wrong")
	if !errors.Is(err, switches.ErrLogin) {
		t.Fatalf("Login(wrong) error = %v; want ErrLogin", err)
	}

	guarded := newFake("4")
	host = guarded.start(t)

	_, err = fss3900.Family().Login(t.Context(), web.New(host), "admin", "Secret123")
	if !errors.Is(err, switches.ErrBlocked) || guarded.form("/LoginNamePass") != nil {
		t.Fatalf("Login() with one attempt left error = %v; want ErrBlocked without trying", err)
	}
}

func TestGroupsOfAnUnknownUser(t *testing.T) {
	t.Parallel()

	_, err := fss3900.Groups(users, "nobody")
	if !errors.Is(err, switches.ErrUnexpected) {
		t.Fatalf("Groups(nobody) error = %v", err)
	}
}
