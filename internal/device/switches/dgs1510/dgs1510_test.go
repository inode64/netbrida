package dgs1510_test

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/inode64/netbrida/internal/device/switches"
	"github.com/inode64/netbrida/internal/device/switches/dgs1510"
	"github.com/inode64/netbrida/internal/secret"
	"github.com/inode64/netbrida/internal/transport/web"
)

const (
	sequence     = "4f2a9c"
	webID        = "5a6b7c8d"
	stackingInfo = "var stacking_mode = ['0'];\nvar master_id = ['1'];"
	rebootScript = "var current_status = ['%s'];\nvar errMsg = ['Reboot refused'];"
	uploadLimit  = 1 << 20
	logout       = "logout"
)

// fake is a DGS-1510 web that accepts admin with password and records the forms it receives.
type fake struct {
	forms map[string]url.Values
	// upload holds the fields and file of the last restore form.
	upload       upload
	backupBody   string
	password     string
	remote       string
	rebootStatus string
	saveFlags    []string
	saveCode     int
	loginCode    int
	mu           sync.Mutex
}

func (f *fake) record(request *http.Request) bool {
	err := request.ParseForm()

	f.mu.Lock()
	defer f.mu.Unlock()

	f.forms[request.URL.Path] = request.PostForm

	cookie, cookieErr := request.Cookie("RpWebID")
	if err != nil || cookieErr != nil {
		return false
	}

	return cookie.Value == webID
}

func (f *fake) form(path string) url.Values {
	f.mu.Lock()
	defer f.mu.Unlock()

	return f.forms[path]
}

func (f *fake) start(t *testing.T) string {
	t.Helper()

	mux := http.NewServeMux()
	mux.HandleFunc("/DataStore/login.js", func(writer http.ResponseWriter, _ *http.Request) {
		script := fmt.Sprintf("var sequence='%s';\nvar remote='%s';\n", sequence, f.remote)
		_, _ = writer.Write([]byte(script)) //nolint:errcheck // Test server.
	})
	mux.HandleFunc("/form/Login", func(writer http.ResponseWriter, request *http.Request) {
		f.record(request)

		if f.loginCode != 0 {
			writer.WriteHeader(f.loginCode)

			return
		}

		form := f.form(request.URL.Path)
		want := dgs1510.LoginHashes(f.password, sequence)

		if form.Get("pn") == "admin" && form.Get("sequence0") == sequence && form.Get("sequence1") == want[0] &&
			form.Get("sequence2") == want[1] && form.Get("sequence3") == want[2] {
			http.Redirect(writer, request, "/html/acctReplyMsg.html?RpWebID="+webID, http.StatusFound)

			return
		}

		http.Redirect(writer, request, "/html/errorpage.html", http.StatusFound)
	})
	mux.HandleFunc("/html/acctReplyMsg.html", func(http.ResponseWriter, *http.Request) {})
	mux.HandleFunc("/DataStore/990_user_account.js", func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = writer.Write([]byte("var a = [['guest','1'],['admin','15']];")) //nolint:errcheck // Test server.
	})
	mux.HandleFunc("/DataStore/prompt_msg.js", func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = writer.Write([]byte(`var msg = ["Save%20failed+now"];`)) //nolint:errcheck // Test server.
	})

	f.files(mux)

	for _, path := range []string{"/form/User_Accounts_Apply", "/form/Save_Apply", "/form/Logout"} {
		mux.HandleFunc(path, func(writer http.ResponseWriter, request *http.Request) {
			if !f.record(request) {
				writer.WriteHeader(http.StatusForbidden)

				return
			}

			if path == "/form/Save_Apply" && f.saveCode != 0 {
				writer.WriteHeader(f.saveCode)

				return
			}

			http.Redirect(writer, request, "/html/errorpage.html", http.StatusFound)
		})
	}

	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)

	return strings.TrimPrefix(server.URL, "http://")
}

// files adds the backup, restore and reboot handlers, which answer only within the session.
func (f *fake) files(mux *http.ServeMux) {
	mux.HandleFunc("/DataStore/369_stacking_info.js", func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = writer.Write([]byte(stackingInfo)) //nolint:errcheck // Test server.
	})
	mux.HandleFunc("/BinFile/config.cfg", func(writer http.ResponseWriter, request *http.Request) {
		if !f.record(request) {
			writer.WriteHeader(http.StatusForbidden)

			return
		}

		_, _ = writer.Write([]byte(f.backupBody)) //nolint:errcheck // Test server.
	})
	mux.HandleFunc("/form/HTTP_Copyfile_Apply", func(writer http.ResponseWriter, request *http.Request) {
		cookie, err := request.Cookie("RpWebID")
		if err != nil || cookie.Value != webID {
			writer.WriteHeader(http.StatusForbidden)

			return
		}

		received, err := readUpload(request, "http_src_file")
		if err != nil {
			writer.WriteHeader(http.StatusBadRequest)

			return
		}

		f.mu.Lock()
		f.upload = received
		f.mu.Unlock()

		http.Redirect(writer, request, "/html/errorpage.html", http.StatusFound)
	})
	mux.HandleFunc("/DataStore/369_reboot.js", func(writer http.ResponseWriter, request *http.Request) {
		if !f.record(request) {
			writer.WriteHeader(http.StatusForbidden)

			return
		}

		f.mu.Lock()
		f.saveFlags = append(f.saveFlags, request.URL.Query().Get("save_flag"))
		status := f.rebootStatus
		f.mu.Unlock()

		_, _ = fmt.Fprintf(writer, rebootScript, status) //nolint:errcheck // Test server.
	})
}

// upload is a restore form as the fake received it.
type upload struct {
	fields map[string]string
	name   string
	data   []byte
}

// readUpload reads a multipart form part by part, each at most uploadLimit bytes, keeping the file of field.
func readUpload(request *http.Request, field string) (upload, error) {
	received := upload{fields: map[string]string{}, name: "", data: nil}

	reader, err := request.MultipartReader()
	if err != nil {
		return received, fmt.Errorf("multipart: %w", err)
	}

	for {
		part, err := reader.NextPart()
		if errors.Is(err, io.EOF) {
			return received, nil
		}

		if err != nil {
			return received, fmt.Errorf("next part: %w", err)
		}

		data, err := io.ReadAll(io.LimitReader(part, uploadLimit))
		if err != nil {
			return received, fmt.Errorf("read part: %w", err)
		}

		if part.FormName() == field {
			received.name, received.data = part.FileName(), data
		} else {
			received.fields[part.FormName()] = string(data)
		}
	}
}

func newFake() *fake {
	return &fake{
		forms:        map[string]url.Values{},
		upload:       upload{fields: nil, name: "", data: nil},
		backupBody:   startupConfig,
		password:     "Secret123",
		remote:       "0",
		rebootStatus: "4",
		saveFlags:    nil,
		saveCode:     0,
		loginCode:    0,
		mu:           sync.Mutex{},
	}
}

func TestLoginHashesMatchTheWebPage(t *testing.T) {
	t.Parallel()

	// Computed independently with Python's hashlib and base64, as the original script did.
	want := [3]string{
		"+EqwfCKV587FujfKip2LHeL5YkuNvx7/hxt0BvMCScc=",
		"1QbK+e43n7ND8KFNLC5EiJMY8U+Yt0aBg5JUgdCgJS8=",
		"frk+VovGcFV/6N7Bggr47bewMquNL/zEKxxvNQIVnKQ=",
	}

	if got := dgs1510.LoginHashes("Secret123", sequence); got != want {
		t.Fatalf("LoginHashes() = %q; want %q", got, want)
	}
}

func TestLoginChangeSaveLogout(t *testing.T) {
	t.Parallel()

	device := newFake()
	host := device.start(t)

	session, err := dgs1510.Family().Login(t.Context(), web.New(host), "admin", "Secret123")
	if err != nil {
		t.Fatalf("Login() error = %v", err)
	}

	if session.Token() != webID {
		t.Fatalf("Token() = %q; want %q", session.Token(), webID)
	}

	err = session.ChangePassword(t.Context(), secret.NewMasker(io.Discard), "admin", "Secret123", "N3w+pass")
	if err != nil {
		t.Fatalf("ChangePassword() error = %v", err)
	}

	change := device.form("/form/User_Accounts_Apply")
	if change.Get("username") != "admin" || change.Get("privilege") != "15" || change.Get("type") != "0" ||
		change.Get("password") != "N3w+pass" || change.Get("action") != "0" {
		t.Fatalf("change form = %v", change)
	}

	err = session.Save(t.Context())
	if err != nil {
		t.Fatalf("Save() error = %v", err)
	}

	err = session.Logout(t.Context())
	if err != nil || device.form("/form/Logout") == nil {
		t.Fatalf("Logout() error = %v, form %v", err, device.form("/form/Logout"))
	}
}

func TestLoginRefusals(t *testing.T) {
	t.Parallel()

	device := newFake()
	host := device.start(t)

	_, err := dgs1510.Family().Login(t.Context(), web.New(host), "admin", "wrong")
	if !errors.Is(err, switches.ErrLogin) {
		t.Fatalf("Login(wrong) error = %v; want ErrLogin", err)
	}

	encrypted := newFake()
	encrypted.remote = "1"
	host = encrypted.start(t)

	_, err = dgs1510.Family().Login(t.Context(), web.New(host), "admin", "Secret123")
	if !errors.Is(err, dgs1510.ErrEncrypted) || errors.Is(err, switches.ErrLogin) {
		t.Fatalf("Login(remote=1) error = %v; want ErrEncrypted, not ErrLogin", err)
	}
}

// A busy web tells nothing about the password.
func TestLoginTellsAFailureOfTheWebFromARefusedPassword(t *testing.T) {
	t.Parallel()

	device := newFake()
	device.loginCode = http.StatusServiceUnavailable

	_, err := dgs1510.Family().Login(t.Context(), web.New(device.start(t)), "admin", "Secret123")
	if !errors.Is(err, switches.ErrUnexpected) || errors.Is(err, switches.ErrLogin) {
		t.Fatalf("Login() error = %v; want the 503, not a refused password", err)
	}
}

func TestSaveFailureCarriesTheNotice(t *testing.T) {
	t.Parallel()

	device := newFake()
	device.saveCode = http.StatusInternalServerError
	host := device.start(t)

	session, err := dgs1510.Family().Login(t.Context(), web.New(host), "admin", "Secret123")
	if err != nil {
		t.Fatal(err)
	}

	err = session.Save(t.Context())
	if err == nil || !strings.Contains(err.Error(), "Save failed+now") {
		t.Fatalf("Save() error = %v; want the prompt_msg notice", err)
	}
}

func TestTimeCommands(t *testing.T) {
	t.Parallel()

	transcript := "DGS-1510> show sntp\nSNTP Server\n192.0.2.9    Synced\n192.0.2.1 Not synced\nDGS-1510> logout\n"

	current := dgs1510.SNTPServers(transcript)
	if !slices.Equal(current, []string{"192.0.2.9", "192.0.2.1"}) {
		t.Fatalf("SNTPServers() = %v", current)
	}

	commands := dgs1510.Commands(current, "192.0.2.1", "core-1")
	for _, want := range []string{"no sntp server 192.0.2.9", "snmp-server name core-1", "y", logout} {
		if !slices.Contains(commands, want) {
			t.Fatalf("Commands() = %q lacks %q", commands, want)
		}
	}

	if slices.Contains(commands, "sntp server 192.0.2.1") || slices.Contains(commands, "no sntp server 192.0.2.1") {
		t.Fatalf("Commands() = %q touches the server it keeps", commands)
	}
}

// The answer of show sntp, as the command reference of the DGS-1510 gives it.
func TestTimeTakesOutTheIPv6ServersToo(t *testing.T) {
	t.Parallel()

	transcript := "Switch# show sntp\n\nSNTP Status            :Enabled\nSNTP Pool Interval     : 720 seconds\n\n" +
		"SNTP Server Status:\n\nSNTP Server      Stratum Version Last Receive\n---------------- ------- ------- ----\n" +
		"192.0.2.9        8       4       00:02:02\n192.0.2.1        7       4       00:01:02 Synced\n" +
		"2001:DB8::2      ------- ------- ---------------\n---------------- ------- ------- ----\n\n" +
		"Total Entries:3\n\nSwitch# logout\n"

	current := dgs1510.SNTPServers(transcript)
	if !slices.Equal(current, []string{"192.0.2.9", "192.0.2.1", "2001:DB8::2"}) {
		t.Fatalf("SNTPServers() = %v", current)
	}

	commands := dgs1510.Commands(current, "192.0.2.1", "")
	if !slices.Contains(commands, "no sntp server 2001:DB8::2") {
		t.Fatalf("Commands() = %q leaves the IPv6 server", commands)
	}
}

// The switch gives the session in the redirect of the login; the page after it fails. The logout names the session as
// every other request does, by its cookie.
func TestALoginCutAfterItsSessionLogsOutAndHidesTheToken(t *testing.T) {
	t.Parallel()

	for name, page := range map[string]func(writer http.ResponseWriter){
		"cut":    func(http.ResponseWriter) { panic(http.ErrAbortHandler) },
		"failed": func(writer http.ResponseWriter) { writer.WriteHeader(http.StatusInternalServerError) },
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			loginFailingAfterIt(t, page)
		})
	}
}

func loginFailingAfterIt(t *testing.T, page func(writer http.ResponseWriter)) {
	t.Helper()

	const token = "5f0d3c1b7a"

	var logouts atomic.Int32

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.URL.Path {
		case "/DataStore/login.js":
			_, err := io.WriteString(writer, "var sequence='abc';var remote='0';")
			if err != nil {
				t.Error(err)
			}
		case "/form/Login":
			writer.Header().Set("Location", "/html/acctReplyMsg.html?RpWebID="+token)
			writer.WriteHeader(http.StatusFound)
		case "/html/acctReplyMsg.html":
			page(writer)
		case "/form/Logout":
			cookie, err := request.Cookie("RpWebID")
			if err == nil && cookie.Value == token {
				logouts.Add(1)
			}
		}
	}))
	t.Cleanup(server.Close)

	_, err := dgs1510.Family().
		Login(t.Context(), web.New(strings.TrimPrefix(server.URL, "http://")), "admin", "Secret1")
	if err == nil || !errors.Is(err, switches.ErrUnexpected) || errors.Is(err, switches.ErrLogin) ||
		strings.Contains(err.Error(), token) || logouts.Load() != 1 {
		t.Fatalf("Login() = %v with %d logouts; want an error without the token and one logout", err, logouts.Load())
	}
}
