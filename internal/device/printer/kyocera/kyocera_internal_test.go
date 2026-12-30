package kyocera

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/secret"
)

const (
	duplicate = "duplicate"
	wrongName = "wrong-name"
)

const ignoredAdd = "ignored-add"

const ignoredDelete = "ignored-delete"

const testToken = "fixture-form-token"

type fakePrinter struct {
	form          string
	capabilities  string
	lastForm      url.Values
	entries       []contact
	logins        int
	logouts       int
	writes        int
	mu            sync.Mutex
	authenticated bool
	refuseLogin   bool
	ignoreWrite   bool
	badPage       bool
}

func newPrinter(t *testing.T) (*fakePrinter, *action.Request, *bytes.Buffer) {
	t.Helper()

	fake := new(fakePrinter)
	fake.form = `<input name="arg07_Name" type="text" maxlength="32">
<input name="arg08_Email" type="text" maxlength="256">
<input name="arg09_SMBAddress" type="text" maxlength="256">
<input name="arg10_SMBPathName" type="text" maxlength="260">
<input name="arg11_SMBLoginName" type="text" maxlength="64">
<input name="SMBPassword" type="password">`
	fake.capabilities = literal("f_address_book_support", "1") + literal("f_Machine_Address_book", "1") +
		literal("f_SMB_Support", "1") + literal("change_password_spec_supported", "1")

	for index := 1; index <= 12; index++ {
		var entry contact

		entry.ID, entry.Number = strconv.Itoa(index), fmt.Sprintf("%04d", index)
		entry.Kind, entry.Name = contactLabel, fmt.Sprintf("Contact %d", index)
		entry.Email = fmt.Sprintf("person%d@example.invalid", index)
		fake.entries = append(fake.entries, entry)
	}

	server := httptest.NewTLSServer(http.HandlerFunc(fake.serve))
	t.Cleanup(server.Close)

	cfg, err := config.Parse([]byte("devices:\n  printer1:\n    type: printer\n    family: kyocera\n" +
		"    address: " + strings.TrimPrefix(server.URL, "https://") + "\n" +
		"    user: admin\n    password: fixture-login-pass\n    tls:\n      skip_verify: true\n"))
	if err != nil {
		t.Fatal(err)
	}

	device, err := cfg.Device("printer1")
	if err != nil {
		t.Fatal(err)
	}

	out := new(bytes.Buffer)
	req := action.NewRequest(cfg, "printer1", device, action.NewArgs(), secret.NewMasker(out))

	return fake, req, out
}

func literal(name, value string) string {
	escaped := strings.NewReplacer(`\`, `\\`, `'`, `\'`, "\n", `\n`).Replace(value)

	return "_pp." + name + " = '" + escaped + "';\n"
}

func writeModel(writer http.ResponseWriter, body string) {
	_, _ = fmt.Fprint(writer, literal("hiddenvalue", testToken)+body) //nolint:errcheck // Test HTTP response.
}

func (f *fakePrinter) serve(writer http.ResponseWriter, request *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if request.Referer() == "" {
		writer.WriteHeader(http.StatusBadRequest)

		return
	}

	switch request.URL.Path {
	case "/":
		cookie := new(http.Cookie)
		cookie.Secure, cookie.HttpOnly, cookie.SameSite = true, true, http.SameSiteStrictMode
		cookie.Name, cookie.Value, cookie.Path = "fixture-session", "session1", "/"
		http.SetCookie(writer, cookie)
	case startPage:
		_, err := request.Cookie("fixture-session")
		if err != nil {
			writer.WriteHeader(http.StatusInternalServerError)
		}
	case strings.SplitN(startModel, "?", 2)[0]:
		if !f.authenticated {
			body := literal("hiddenvalue", "") + literal("f_getAuthModeIndex", "_mode_off") + literal("userType", "")
			_, _ = fmt.Fprint(writer, body) //nolint:errcheck // Test HTTP response.

			return
		}

		writeModel(writer, literal("f_getAuthModeIndex", "_mode_off")+literal("userType", "_login_admin"))
	case loginCGI:
		f.login(writer, request)
	default:
		if !f.authenticated {
			writer.WriteHeader(http.StatusForbidden)

			return
		}

		f.book(writer, request)
	}
}

func (f *fakePrinter) login(writer http.ResponseWriter, request *http.Request) {
	err := request.ParseForm()

	expectedToken := ""
	if f.authenticated {
		expectedToken = testToken
	}

	if err != nil || request.PostForm.Get("hidden") != expectedToken {
		writer.WriteHeader(http.StatusBadRequest)

		return
	}

	if request.PostForm.Get("func") == "authLogout" {
		f.authenticated = false
		f.logouts++
	} else {
		f.logins++
		cookie, cookieErr := request.Cookie("fixture-session")
		f.authenticated = !f.refuseLogin && cookieErr == nil && cookie != nil &&
			request.PostForm.Get("arg01_UserName") == "admin" &&
			request.PostForm.Get("arg02_Password") == "fixture-login-pass"
	}

	http.Redirect(writer, request, startPage, http.StatusFound)
}

func (f *fakePrinter) book(writer http.ResponseWriter, request *http.Request) {
	switch request.URL.Path {
	case deviceModel:
		writeModel(writer, f.capabilities)
	case "/basic/AddrBook_Addr_NewCntct_Prpty.htm":
		writeModel(writer, f.form)
	case modelPrefix + listModel:
		f.list(writer, request)
	case modelPrefix + contactModel:
		if request.URL.Query().Get("arg4") == "0" {
			writeModel(writer, literal("emptyMemoryId", "0020/0021/0022")+literal("name", "")+
				literal(
					"emailAddress",
					"",
				)+literal("smbHostName", "")+literal("smbLoginName", "")+literal("smbPath", ""))

			return
		}

		for _, entry := range f.entries {
			if entry.ID == request.URL.Query().Get("arg5") {
				writeModel(writer, literal("number", entry.Number)+literal("name", entry.Name)+
					literal("emailAddress", entry.Email)+literal("smbHostName", entry.Host)+
					literal("smbPath", entry.Path)+literal("smbLoginName", entry.User)+
					literal("smbPassword", "never-list-this-secret"))

				return
			}
		}

		writer.WriteHeader(http.StatusNotFound)
	case setCGI:
		f.change(writer, request)
	default:
		writer.WriteHeader(http.StatusNotFound)
	}
}

func (f *fakePrinter) list(writer http.ResponseWriter, request *http.Request) {
	page, err := strconv.Atoi(request.URL.Query().Get("arg1"))
	if err != nil || page < 1 {
		writer.WriteHeader(http.StatusBadRequest)

		return
	}

	start := min((page-1)*pageSize, len(f.entries))
	entries := f.entries[start:min(start+pageSize, len(f.entries))]
	body := literal("h_getAbpTotalCount", strconv.Itoa(len(f.entries))) +
		literal("h_getAbpListCount", strconv.Itoa(len(entries)))

	var rows strings.Builder

	for index, entry := range entries {
		identifier := entry.ID
		if f.badPage && page > 1 {
			identifier = "1"
		}

		kind := contactKind
		if entry.Kind == groupLabel {
			kind = groupKind
		}

		_, _ = rows.WriteString( //nolint:errcheck // strings.Builder never fails.
			fmt.Sprintf("index = parseInt('%d', 10);\n", index) + literal("AddrNumber[index]", identifier) +
				literal("AddrType[index]", entry.Name) + literal("AddrwlmType[index]", kind),
		)
	}

	body += rows.String()

	writeModel(writer, body)
}

func (f *fakePrinter) change(writer http.ResponseWriter, request *http.Request) {
	err := request.ParseForm()
	if err != nil || request.PostForm.Get("hidden") != testToken {
		writer.WriteHeader(http.StatusBadRequest)

		return
	}

	f.writes++
	f.lastForm = request.PostForm
	form := request.PostForm
	result := resultAdd

	if form.Get("func") == "addAbpPersonal" {
		if !f.ignoreWrite {
			entry := contact{
				ID: "20", Number: form.Get("arg06_sID"), Kind: contactLabel, Name: form.Get("arg07_Name"),
				Email: form.Get("arg08_Email"), Host: form.Get("arg09_SMBAddress"), Path: form.Get("arg10_SMBPathName"),
				User: form.Get("arg11_SMBLoginName"),
			}
			f.entries = append(f.entries, entry)
		}
	} else {
		result = resultDelete

		if !f.ignoreWrite && form.Get("arg04_MemoryIDNum") == "1" && form.Get("arg05_AllID") == "0" {
			f.entries = slices.DeleteFunc(
				f.entries,
				func(entry contact) bool { return entry.ID == form.Get("arg16_ID") },
			)
		}
	}

	body := "<html>" + result + "</html>"
	_, _ = fmt.Fprint(writer, body) //nolint:errcheck // Test HTTP response.
}

func TestListContacts(t *testing.T) {
	t.Parallel()

	fake, req, out := newPrinter(t)
	fake.entries[0].Name = "L'Équipe & café"

	err := listContacts(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}

	var entries []contact

	err = json.Unmarshal(out.Bytes(), &entries)
	if err != nil || len(entries) != 12 || entries[0].Name != fake.entries[0].Name || entries[11].Email == "" {
		t.Fatalf("incomplete contacts: %s (%v)", out, err)
	}

	if strings.Contains(out.String(), "never-list-this-secret") || fake.logins != 1 || fake.logouts != 1 ||
		fake.writes != 0 {
		t.Fatalf("unexpected secret, login, logout or write: %s", out)
	}
}

func TestAddDeleteContact(t *testing.T) {
	t.Parallel()

	fake, req, out := newPrinter(t)
	req.Args.Set("name", "New & 'contact'")
	req.Args.Set(emailField, "new@example.invalid")
	req.Args.Set(hostField, "files.example.invalid")
	req.Args.Set(userField, `EXAMPLE\scanner`)
	req.Args.Set(pathField, `scans\new`)

	passwordFile := filepath.Join(t.TempDir(), "smb-password")

	err := os.WriteFile(passwordFile, []byte("fixture-smb-password\n"), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	req.Args.Set(passwordFileField, passwordFile)

	err = addContact(t.Context(), req)
	if err != nil || fake.writes != 1 || len(fake.entries) != 13 {
		t.Fatalf("add: %v, %s", err, out)
	}

	if fake.lastForm.Get("arg12_SMBPassword") != "fixture-smb-password" ||
		strings.Contains(out.String(), "fixture-smb-password") {
		t.Fatal("SMB password was not sent correctly or was included in output")
	}

	req.Args.Set("id", "20")

	err = deleteContact(t.Context(), req)
	if err != nil || fake.writes != 2 || len(fake.entries) != 12 || fake.logouts != 2 {
		t.Fatalf("delete: %v, %s", err, out)
	}

	if fake.lastForm.Get("arg16_ID") != "20" || fake.lastForm.Get("arg05_AllID") != "0" {
		t.Fatal("delete did not target exactly one contact")
	}
}

func TestRefusals(t *testing.T) {
	t.Parallel()

	scenarios := []string{
		"login",
		"pagination",
		duplicate,
		wrongName,
		groupLabel,
		ignoredAdd,
		ignoredDelete,
		"global-password",
	}
	for _, scenario := range scenarios {
		t.Run(scenario, func(t *testing.T) {
			t.Parallel()

			fake, req, _ := newPrinter(t)
			run := configureRefusal(fake, req, scenario)

			err := run(t.Context(), req)
			if err == nil {
				t.Fatal("operation unexpectedly succeeded")
			}

			wantWrites := 0
			if strings.HasPrefix(scenario, "ignored-") {
				wantWrites = 1
			}

			asked := slices.Contains([]string{duplicate, wrongName, groupLabel}, scenario)
			if asked && !errors.Is(err, action.ErrArguments) {
				t.Fatalf("%s: %v; want %v", scenario, err, action.ErrArguments)
			}

			if fake.writes != wantWrites || fake.logins > 1 {
				t.Fatalf("writes=%d logins=%d: %v", fake.writes, fake.logins, err)
			}
		})
	}
}

func configureRefusal(
	fake *fakePrinter,
	req *action.Request,
	scenario string,
) func(context.Context, *action.Request) error {
	switch scenario {
	case "login":
		fake.refuseLogin = true
	case "pagination":
		fake.badPage = true
	case "global-password":
		req.Config.Global.Credentials.Password = req.Device.Credentials.Password
		req.Device.Credentials.Password = ""
	case duplicate, ignoredAdd:
		req.Args.Set("name", fake.entries[0].Name)
		req.Args.Set(emailField, "new@example.invalid")

		if scenario == ignoredAdd {
			req.Args.Set("name", "New contact")

			fake.ignoreWrite = true
		}

		return addContact
	case wrongName, groupLabel, ignoredDelete:
		req.Args.Set("id", "1")
		req.Args.Set("name", fake.entries[0].Name)

		if scenario == wrongName {
			req.Args.Set("name", "Someone else")
		}

		if scenario == groupLabel {
			fake.entries[0].Kind = groupLabel
		}

		fake.ignoreWrite = scenario == ignoredDelete

		return deleteContact
	}

	return listContacts
}

func TestParseModelRejectsMalformedData(t *testing.T) {
	t.Parallel()

	for _, body := range []string{
		"<html>Login</html>", literal("hiddenvalue", testToken) + "index = parseInt('30',10);",
		literal("hiddenvalue", testToken) + literal("AddrNumber[index]", "1"),
		literal("hiddenvalue", testToken) + `_pp.name = '\q';`,
	} {
		_, err := parseModel(body)
		if !errors.Is(err, errModel) {
			t.Fatalf("accepted malformed model: %q, %v", body, err)
		}
	}

	decoded, err := decodeString(`L\'\u00e9quipe &amp; a\/b\\c`)
	if err != nil || decoded != "L'équipe & a/b\\c" {
		t.Fatalf("decode: %q, %v", decoded, err)
	}
}

func TestInvalidDestinationsDoNotLogIn(t *testing.T) {
	t.Parallel()

	cases := []struct{ field, value string }{
		{nameField, ""},
		{emailField, "two@example.invalid,other@example.invalid"},
		{hostField, "https://files.example.invalid"},
		{userField, ""},
		{pathField, ""},
		{nameField, "bad\nname"},
	}
	for _, test := range cases {
		fake, req, _ := newPrinter(t)
		req.Args.Set(nameField, "Contact")
		req.Args.Set(emailField, "scan@example.invalid")
		req.Args.Set(hostField, "files.example.invalid")
		req.Args.Set(userField, "scanner")
		req.Args.Set(pathField, "scans")
		req.Args.Set(test.field, test.value)

		err := addContact(t.Context(), req)
		if !errors.Is(err, action.ErrArguments) || fake.logins != 0 {
			t.Fatalf("%s=%q: %v, logins %d", test.field, test.value, err, fake.logins)
		}
	}
}

func TestCancellationStillLogsOut(t *testing.T) {
	t.Parallel()

	fake, req, _ := newPrinter(t)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	err := withSession(ctx, req, func(_ *session) error {
		cancel()

		return ctx.Err()
	})
	if !errors.Is(err, context.Canceled) || fake.logouts != 1 || fake.authenticated {
		t.Fatalf("canceled session was not logged out: %v", err)
	}
}

// A run that ends between the login and the page that gives the token still logs out.
func TestARunCutAfterTheLoginLogsOut(t *testing.T) {
	t.Parallel()

	fake, req, _ := newPrinter(t)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		fake.mu.Lock()
		logged := fake.authenticated
		fake.mu.Unlock()

		if logged && ctx.Err() == nil {
			cancel()
			// Any answer, even an empty one, could reach the client before it notices the cancellation.
			<-request.Context().Done()
			panic(http.ErrAbortHandler)
		}

		fake.serve(writer, request)
	}))
	t.Cleanup(server.Close)

	req.Device.Address = strings.TrimPrefix(server.URL, "https://")

	err := listContacts(ctx, req)
	if !errors.Is(err, context.Canceled) || fake.logouts != 1 || fake.authenticated {
		t.Fatalf("list cut after the login: %v, %d logouts, session open %v; want %v and one logout", err,
			fake.logouts, fake.authenticated, context.Canceled)
	}
}
