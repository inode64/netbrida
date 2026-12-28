package dgs2000_test

import (
	"cmp"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/inode64/netbrida/internal/device/switches"
	"github.com/inode64/netbrida/internal/device/switches/dgs2000"
	"github.com/inode64/netbrida/internal/secret"
	"github.com/inode64/netbrida/internal/transport/web"
)

const (
	gambit       = "A1B2C3D4E5F60718293A4B5C6D7E8F90"
	statusScript = `var Ret = {"ConfigOperStatus":"%s"};`
	uploadLimit  = 1 << 20
)

// fake is a DGS-2000 web that accepts admin with Secret123 and records the RPC forms posted to it.
type fake struct {
	key *rsa.PrivateKey
	// templates answer CommonGet by template, before the defaults of rpc.
	templates map[string]string
	// upload holds the fields and file of the last restore form; restoreStatus is what
	// fw_cfg_status_data.js reports.
	upload        upload
	queries       []string
	restoreStatus string
	refusal       string // Answer to every form instead of its success.
	posts         []map[string]any
	statuses      int
	logouts       int
	loginCode     int
	mu            sync.Mutex
}

func (f *fake) decrypt(t *testing.T, value string) string {
	t.Helper()

	data, err := base64.StdEncoding.DecodeString(value)
	if err != nil {
		return ""
	}

	plain, err := rsa.DecryptPKCS1v15(nil, f.key, data) //nolint:staticcheck // The switch's own scheme.
	if err != nil {
		return ""
	}

	return string(plain)
}

func (f *fake) rpc(writer http.ResponseWriter, request *http.Request) {
	if request.Header.Get("Authorization") != "Bearer "+gambit {
		writer.WriteHeader(http.StatusUnauthorized)

		return
	}

	var call struct {
		Method string          `json:"method"`
		Params json.RawMessage `json:"params"`
	}

	if json.Unmarshal([]byte(request.PostFormValue("RPC")), &call) != nil {
		writer.WriteHeader(http.StatusBadRequest)

		return
	}

	f.mu.Lock()
	defer f.mu.Unlock()

	answer := `{"error":{"code":0}}`

	// CommonGet sends {"Template": name}; BatchPost a list or one form, where this finds no template.
	var params map[string]any

	_ = json.Unmarshal(call.Params, &params) //nolint:errcheck // A list leaves no template.

	template, isRead := params["Template"].(string)

	switch {
	case call.Method == "BatchPost":
		f.posts = append(f.posts, forms(call.Params)...)
		answer = cmp.Or(f.refusal, answer)
	case isRead && f.templates[template] != "":
		answer = f.templates[template]
	case strings.Contains(string(call.Params), "sysCfgGlobal"):
		answer = `{"result":{"cfgNextBootConfigId":2}}`
	case strings.Contains(string(call.Params), "sysTftpCfgTargetGroup"):
		f.statuses++
		answer = `{"result":{"tftpCfgTargetTftpOperationStatus":"1"}}`
	}

	_, _ = writer.Write([]byte(answer)) //nolint:errcheck // Test server.
}

// forms are the forms of a BatchPost: a list, or one object as the reboot page sends it.
func forms(params json.RawMessage) []map[string]any {
	var list []map[string]any
	if json.Unmarshal(params, &list) == nil {
		return list
	}

	var one map[string]any

	_ = json.Unmarshal(params, &one) //nolint:errcheck // A bad form fails the assertions.

	return []map[string]any{one}
}

// files adds the backup, restore and restore status handlers.
func (f *fake) files(mux *http.ServeMux) {
	mux.HandleFunc("/csr1.conf", func(writer http.ResponseWriter, request *http.Request) {
		f.mu.Lock()
		f.queries = append(f.queries, request.URL.RawQuery)
		f.mu.Unlock()

		if request.URL.Query().Get("Gambit") != gambit {
			writer.WriteHeader(http.StatusUnauthorized)

			return
		}

		_, _ = writer.Write([]byte(savedConfig)) //nolint:errcheck // Test server.
	})
	mux.HandleFunc("/iss/config_backup.html", func(writer http.ResponseWriter, request *http.Request) {
		received, err := readUpload(request, "restorebrowse")
		if err != nil || received.fields["Gambit"] != gambit {
			writer.WriteHeader(http.StatusUnauthorized)

			return
		}

		f.mu.Lock()
		f.upload = received
		f.mu.Unlock()
	})
	mux.HandleFunc("/iss/specific/fw_cfg_status_data.js", func(writer http.ResponseWriter, request *http.Request) {
		if request.Header.Get("Authorization") != "Bearer "+gambit {
			writer.WriteHeader(http.StatusUnauthorized)

			return
		}

		f.mu.Lock()
		defer f.mu.Unlock()

		_, _ = fmt.Fprintf(writer, statusScript, f.restoreStatus) //nolint:errcheck // Test server.
	})
}

func (f *fake) start(t *testing.T) string {
	t.Helper()

	der, err := x509.MarshalPKIXPublicKey(&f.key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/iss/specific/web_pub_key_data.js", func(writer http.ResponseWriter, _ *http.Request) {
		script := "var key = '-----BEGIN PUBLIC KEY-----" + base64.StdEncoding.EncodeToString(der) +
			"-----END PUBLIC KEY-----';"
		_, _ = writer.Write([]byte(script)) //nolint:errcheck // Test server.
	})
	mux.HandleFunc("/iss/specific/web_login_data.js", func(writer http.ResponseWriter, request *http.Request) {
		if f.loginCode != 0 {
			writer.WriteHeader(f.loginCode)

			return
		}

		query := request.URL.Query()
		answer := "Ret={'error':{'code': 1}, 'gambit':''}"

		if request.Header.Get("Authorization") == "Bearer null" && f.decrypt(t, query.Get("pelican")) == "admin" &&
			f.decrypt(t, query.Get("pinkpanther")) == "Secret123" {
			answer = "Ret={'error':{'code': 0}, 'gambit':'" + gambit + "'}"
		}

		_, _ = writer.Write([]byte(answer)) //nolint:errcheck // Test server.
	})
	mux.HandleFunc("/iss/specific/rpc.js", f.rpc)
	f.files(mux)
	mux.HandleFunc("/wmi/logout", func(_ http.ResponseWriter, request *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()

		if request.URL.Query().Get("Gambit") == gambit {
			f.logouts++
		}
	})

	server := httptest.NewServer(mux)
	t.Cleanup(server.Close)

	return strings.TrimPrefix(server.URL, "http://")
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

func newFake(t *testing.T) *fake {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, 1024) //nolint:gosec // A throwaway key for a test server.
	if err != nil {
		t.Fatal(err)
	}

	return &fake{
		key:           key,
		templates:     map[string]string{},
		upload:        upload{fields: nil, name: "", data: nil},
		queries:       nil,
		restoreStatus: "1",
		refusal:       "",
		posts:         nil,
		statuses:      0,
		logouts:       0,
		loginCode:     0,
		mu:            sync.Mutex{},
	}
}

func TestLoginChangeSaveLogout(t *testing.T) {
	t.Parallel()

	device := newFake(t)
	host := device.start(t)

	session, err := dgs2000.Family().Login(t.Context(), web.New(host), "admin", "Secret123")
	if err != nil {
		t.Fatalf("Login() error = %v", err)
	}

	if session.Token() != gambit {
		t.Fatalf("Token() = %q", session.Token())
	}

	err = session.ChangePassword(t.Context(), secret.NewMasker(io.Discard), "admin", "Secret123", "N3w<pass&")
	if err != nil {
		t.Fatalf("ChangePassword() error = %v", err)
	}

	err = session.Save(t.Context())
	if err != nil {
		t.Fatalf("Save() error = %v", err)
	}

	err = session.Logout(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	device.check(t)
}

// The web may quote the form it refuses, and the start of the answer in the error may end in a password.
func TestChangePasswordNeverShowsPartOfOneWhenRefused(t *testing.T) {
	t.Parallel()

	const (
		next  = "NewSecret456"
		shown = 100
	)

	device := newFake(t)
	device.refusal = strings.Repeat("-", shown-len(next)/2) + next

	session, err := dgs2000.Family().Login(t.Context(), web.New(device.start(t)), "admin", "Secret123")
	if err != nil {
		t.Fatal(err)
	}

	masker := secret.NewMasker(io.Discard)
	masker.Add(next, "<NEW-PASSWORD>")

	err = masker.Error(session.ChangePassword(t.Context(), masker, "admin", "Secret123", next))
	if !errors.Is(err, switches.ErrUnexpected) || strings.Contains(err.Error(), next[:len(next)/2]) {
		t.Fatalf("ChangePassword() error = %v; want ErrUnexpected without any part of the password", err)
	}
}

// check verifies the forms a change, a save and a logout leave.
func (f *fake) check(t *testing.T) {
	t.Helper()

	f.mu.Lock()
	defer f.mu.Unlock()

	if len(f.posts) != 2 || f.statuses != 1 || f.logouts != 1 {
		t.Fatalf("posts %v, status reads %d, logouts %d", f.posts, f.statuses, f.logouts)
	}

	change, save := f.posts[0], f.posts[1]
	if change["FuncName"] != "webuseraccountmodify" || change["userPassword"] != "N3w<pass&" ||
		change["userOldPassword"] != "Secret123" || change["userEncrypt"] != float64(1) {
		t.Fatalf("change form = %v; userEncrypt must be the number 1", change)
	}

	if save["FuncName"] != "cfgInfoConfig" || save["cfgOperConfigId"] != "2" || save["cfgSave"] != float64(1) {
		t.Fatalf("save form = %v; the configuration id goes as text", save)
	}
}

func TestLoginRefused(t *testing.T) {
	t.Parallel()

	host := newFake(t).start(t)

	_, err := dgs2000.Family().Login(t.Context(), web.New(host), "admin", "wrong")
	if !errors.Is(err, switches.ErrLogin) {
		t.Fatalf("Login(wrong) error = %v; want ErrLogin", err)
	}
}

// A busy web tells nothing about the password.
func TestLoginTellsAFailureOfTheWebFromARefusedPassword(t *testing.T) {
	t.Parallel()

	device := newFake(t)
	device.loginCode = http.StatusServiceUnavailable

	_, err := dgs2000.Family().Login(t.Context(), web.New(device.start(t)), "admin", "Secret123")
	if !errors.Is(err, switches.ErrUnexpected) || errors.Is(err, switches.ErrLogin) {
		t.Fatalf("Login() error = %v; want the 503, not a refused password", err)
	}
}

func TestTimeCommands(t *testing.T) {
	t.Parallel()

	commands := dgs2000.Commands("192.0.2.1", "")
	want := []string{
		"config sntp primary 192.0.2.1 poll-interval 720", "enable sntp",
		"config time_zone operator + hour 1 min 0", "logout",
	}

	if !slices.Equal(commands, want) {
		t.Fatalf("Commands() = %q; want %q", commands, want)
	}

	if named := dgs2000.Commands("192.0.2.1", "core-1"); !slices.Contains(named, "config snmp system_name core-1") {
		t.Fatalf("Commands() with a name = %q", named)
	}
}
