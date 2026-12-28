package sharp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/printer"
	"github.com/inode64/netbrida/internal/secret"
)

const (
	testPassword = "fixture-printer-pass"
	testToken    = "fixture-form-token"
	testCookie   = "MFPSESSIONID"
)

// page wraps body in the frame of the web: a title naming the model, a menu with a form of its own, and the
// main area.
func page(heading, body string) string {
	return `<html><head><title>` + heading + ` - MX-TEST1</title></head><body>` +
		`<div id="menu"><form name="search"><input name="search" type="text"></form></div>` +
		`<div id="main" class="floatBox">` + body + `</div></body></html>`
}

func loginPageHTML(failed bool) string {
	notice := ""
	if failed {
		notice = `<p class="err">"Authentication failed."</p>`
	}

	return page("Login", notice+`<form name="login" method="post" onsubmit="return false;">`+
		`<input name="loginbtn" type="submit" value="Login(P)">`+
		`<input name="ggt_textbox(20002)" type="text" value="">`+
		`<input name="ggt_textbox(20003)" type="password" value="">`+
		`<select name="ggt_select(20004)" size="1"><option value="0">Local</option>`+
		`<option value="1">Network</option></select>`+
		`<input type="hidden" name="action" value="">`+
		`<input type="hidden" name="token2" value="`+testToken+`">`+
		`<input type="hidden" name="ordinate" value="">`+
		`<input type="hidden" name="ggt_hidden(20008)" value="0"></form>`)
}

func sharpPages() map[string]string {
	return map[string]string{
		mainPage: page("Machine Identification", `<table class="mimicTable">`+
			`<tr><td colspan="2"><img src="body.png" alt="Machine"></td></tr>`+
			`<tr><td>Serial Number:</td><td>0000000001</td></tr>`+
			`<tr><td>Name:</td><td><a href="/mfpinfo.html">OFFICE-MFP</a></td></tr>`+
			`<tr><td>Model Name:</td><td>MX-TEST1</td></tr>`+
			`<tr><td>Current Status:</td><td class="noserch">Paper jam</td></tr></table>`+
			`<h2>Supply Status</h2><table class="matrix"><thead><tr><th>Supply</th><th colspan="2">Status</th></tr>`+
			`</thead><tbody><tr><td>Toner Black</td><td>Over 25%</td><td><div class="colorBar">`+
			`<div style="width:50%;">&nbsp;</div></div></td></tr>`+
			`<tr><td>Toner Cyan</td><td>Below 10%</td><td></td></tr></tbody></table>`+
			`<h2>Paper Tray Status</h2><table class="matrix"><thead><tr><th>Tray</th><th>Status</th><th>Size</th>`+
			`</tr></thead><tbody><tr><td>Tray 1</td><td>100%</td><td>A4</td></tr>`+
			`<tr><td>Bypass Tray</td><td>Empty</td><td>Unknown</td></tr></tbody></table>`+
			`<table class="layout"><tr><td>Screen pattern:</td><td><select name="p"><option>1</option></select>`+
			`</td></tr></table>`),
		firmwarePage: page("Firmware Version", `<table class="layout"><tr><td>S/N: 0000000001</td>`+
			`<td>BUNDLE 0100T100_00000000</td></tr></table><table class="matrix"><thead><tr><th>Firmware</th>`+
			`<th>Version</th></tr></thead><tbody><tr><td>ICU-MAIN</td><td>01.00.T1.00</td></tr></tbody></table>`),
		countPage: page("Total Count", `<table class="layout"><tr><td>Update Time:</td><td>2026/01/01</td></tr>`+
			`</table><table class="matrix"><thead><tr><th>Total Count</th><th>Count</th></tr></thead><tbody>`+
			`<tr><td>Black &amp; White</td><td>1500</td></tr><tr><td>Full Color</td><td>`+"\u202a70\u202c"+`</td></tr>`+
			`</tbody></table><table class="matrix"><thead><tr><th>Job</th><th>Count</th></tr></thead><tbody>`+
			`<tr><td>Copy</td><td>12</td></tr></tbody></table>`),
	}
}

// fakeSharp is the web of a Sharp printer that records the requests it answers.
type fakeSharp struct {
	server *httptest.Server
	// users answers the pages of the user accounts; nil leaves them unknown.
	users *fakeUsers
	// contacts answers the pages of the address book; nil leaves them unknown.
	contacts *fakeContacts
	// remote answers the page of the operation settings; nil leaves it unknown.
	remote   *fakeRemote
	session  string
	requests []string
	mutex    sync.Mutex
}

func newSharp(t *testing.T) *fakeSharp {
	t.Helper()

	fake := &fakeSharp{
		server: nil, users: nil, contacts: nil, remote: nil, session: "", requests: nil, mutex: sync.Mutex{},
	}
	fake.server = httptest.NewTLSServer(http.HandlerFunc(fake.serve))
	t.Cleanup(fake.server.Close)

	return fake
}

func (f *fakeSharp) serve(writer http.ResponseWriter, request *http.Request) {
	f.mutex.Lock()
	defer f.mutex.Unlock()

	target := request.URL.RequestURI()
	f.requests = append(f.requests, request.Method+" "+target)
	cookie, _ := request.Cookie(testCookie) //nolint:errcheck // A missing cookie means no session.

	switch {
	case target == loginPage && request.Method == http.MethodGet:
		session := new(http.Cookie)
		session.Name, session.Value, session.Path = testCookie, "s1", "/"
		session.Secure, session.HttpOnly, session.SameSite = true, true, http.SameSiteStrictMode
		http.SetCookie(writer, session)
		writeText(writer, loginPageHTML(false))
	case target == loginPage:
		f.login(writer, request, cookie)
	case target == logoutPage:
		f.session = ""

		redirect(writer, "/login.html?/main.html")
	case cookie != nil && cookie.Value == f.session && f.session != "":
		f.serveLoggedIn(writer, request, target)
	default:
		redirect(writer, "/login.html?"+target)
	}
}

// serveLoggedIn answers a request of the session: the pages of the fixture, then the address book, the operation
// settings and the user accounts when the test has them.
func (f *fakeSharp) serveLoggedIn(writer http.ResponseWriter, request *http.Request, target string) {
	switch {
	case sharpPages()[target] != "":
		writeText(writer, sharpPages()[target])
	case f.contacts != nil && (request.URL.Path == contactListPage || request.URL.Path == contactEntryPage):
		f.contacts.serve(writer, request)
	case f.remote != nil && request.URL.Path == operationPage:
		f.remote.serve(writer, request)
	case f.users != nil:
		f.users.serve(writer, request)
	default:
		redirect(writer, "/login.html?"+target)
	}
}

// login accepts the user and password of the fixture sent as the page sends them, with the cookie of the
// login page.
func (f *fakeSharp) login(writer http.ResponseWriter, request *http.Request, cookie *http.Cookie) {
	_ = request.ParseForm() //nolint:errcheck // A broken form fails the login.
	form := request.PostForm

	if form.Get("ggt_textbox(20002)") == "admin" && form.Get("ggt_textbox(20003)") == testPassword &&
		form.Get("token2") == testToken && form.Get("action") == loginButton &&
		form.Get("ggt_select(20004)") == "0" && cookie != nil {
		f.session = cookie.Value

		redirect(writer, mainPage)

		return
	}

	writeText(writer, loginPageHTML(true))
}

func redirect(writer http.ResponseWriter, location string) {
	writer.Header().Set("Location", location)
	writer.WriteHeader(http.StatusFound)
}

func writeText(writer http.ResponseWriter, text string) {
	_, _ = writer.Write([]byte(text)) //nolint:errcheck // Test server.
}

func (f *fakeSharp) count(request string) int {
	f.mutex.Lock()
	defer f.mutex.Unlock()

	count := 0

	for _, made := range f.requests {
		if made == request {
			count++
		}
	}

	return count
}

func (f *fakeSharp) request(t *testing.T, credentials string) (*action.Request, *bytes.Buffer) {
	t.Helper()

	cfg, err := config.Parse([]byte("global:\n  user: admin\n  password: switches-pass\n" +
		"devices:\n  imp1:\n    address: " + strings.TrimPrefix(f.server.URL, "https://") + "\n" +
		"    type: printer\n    family: sharp\n    tls:\n      skip_verify: true\n" + credentials))
	if err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer

	req := action.NewRequest(cfg, "imp1", cfg.Devices["imp1"], action.NewArgs(), secret.NewMasker(&out))
	req.Family = printer.Sharp

	return req, &out
}

func TestStatusReadsTheWebAsThePrinterWordsIt(t *testing.T) {
	t.Parallel()

	fake := newSharp(t)
	req, out := fake.request(t, "    password: "+testPassword+"\n")

	err := status(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}

	want := "imp1: MX-TEST1, serial 0000000001, firmware 0100T100_00000000\n" +
		"  Name: OFFICE-MFP\n" +
		"  Current Status: Paper jam\n" +
		"  Supply Status\n" +
		"    Toner Black  Over 25%\n" +
		"    Toner Cyan   Below 10%\n" +
		"  Paper Tray Status\n" +
		"    Tray 1       100%, A4\n" +
		"    Bypass Tray  Empty, Unknown\n" +
		"  Total Count\n" +
		"    Black & White  1500\n" +
		"    Full Color     70\n"
	if out.String() != want {
		t.Fatalf("status\n%s\nwant\n%s", out.String(), want)
	}

	if fake.count("POST "+loginPage) != 1 || fake.count("GET "+logoutPage) != 1 {
		t.Fatalf("requests %v; want one login and one logout", fake.requests)
	}
}

func TestCheckAndUptime(t *testing.T) {
	t.Parallel()

	fake := newSharp(t)
	req, out := fake.request(t, "    password: "+testPassword+"\n")

	for _, run := range []func(context.Context, *action.Request) error{check, uptime} {
		err := run(t.Context(), req)
		if err != nil {
			t.Fatal(err)
		}
	}

	want := "imp1 (sharp): web login as admin accepted\nmodel: MX-TEST1\nserial: 0000000001\n" +
		"firmware: 0100T100_00000000\n"
	if out.String() != want {
		t.Fatalf("check and uptime\n%s\nwant\n%s", out.String(), want)
	}
}

func TestRefusedLoginIsTriedOnce(t *testing.T) {
	t.Parallel()

	fake := newSharp(t)
	req, out := fake.request(t, "    password: wrong-pass\n")

	err := check(t.Context(), req)
	if err == nil || !errors.Is(err, errLogin) {
		t.Fatalf("check with a wrong password: %v; want errLogin", err)
	}

	if fake.count("POST "+loginPage) != 1 || strings.Contains(out.String()+err.Error(), "wrong-pass") {
		t.Fatalf("requests %v, output %q; want one attempt and the password hidden", fake.requests, out.String())
	}
}

func TestWithoutAPasswordOfItsOwnTheWebIsLeftAlone(t *testing.T) {
	t.Parallel()

	fake := newSharp(t)
	req, _ := fake.request(t, "")

	err := status(t.Context(), req)
	if !errors.Is(err, action.ErrNoCommunity) {
		t.Fatalf("status without a password of its own or a community: %v; want the SNMP error", err)
	}

	for _, run := range []func(context.Context, *action.Request) error{check, uptime} {
		err = run(t.Context(), req)
		if !errors.Is(err, action.ErrUnsupported) {
			t.Fatalf("web function without a password of its own: %v; want unsupported", err)
		}
	}

	if len(fake.requests) != 0 {
		t.Fatalf("requests %v; want none", fake.requests)
	}
}

func TestFillLoginNeedsOneUserAndOnePasswordField(t *testing.T) {
	t.Parallel()

	_, err := fillLogin(page("Login", `<form name="login"><input name="a" type="text"></form>`), "u", "p")
	if !errors.Is(err, errUnexpected) {
		t.Fatalf("form without a password field: %v; want errUnexpected", err)
	}

	_, err = fillLogin(page("Main", "<p>no form</p>"), "u", "p")
	if !errors.Is(err, errUnexpected) {
		t.Fatalf("page without a login form: %v; want errUnexpected", err)
	}
}

// The printer takes few administrators at once: a cancelled run must not leave its session open.
func TestCancellationStillLogsOut(t *testing.T) {
	t.Parallel()

	fake, req, _ := userRequest(t, nil)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	err := withSession(ctx, req, func(*session) error {
		cancel()

		return ctx.Err()
	})
	if !errors.Is(err, context.Canceled) || fake.count("GET "+logoutPage) != 1 || fake.session != "" {
		t.Fatalf("withSession = %v, administrator session %q left open; requests %v", err, fake.session, fake.requests)
	}
}

// The printer opens the session with the login, even if its answer does not arrive whole or the run ends meanwhile.
func TestALoginWithoutItsAnswerLogsOut(t *testing.T) {
	t.Parallel()

	for _, cancelled := range []bool{false, true} {
		t.Run(fmt.Sprintf("cancelled %t", cancelled), func(t *testing.T) {
			t.Parallel()

			fake, req, _ := userRequest(t, nil)
			inner := fake.server.Config.Handler

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			fake.server.Config.Handler = http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				login := request.Method == http.MethodPost && request.URL.RequestURI() == loginPage
				if login {
					writer.Header().Set("Content-Length", "4096")
				}

				inner.ServeHTTP(writer, request)

				if login && cancelled {
					cancel()
					<-request.Context().Done()
				}
			})

			err := withSession(ctx, req, func(*session) error { return nil })
			if err == nil || fake.count("GET "+logoutPage) != 1 {
				t.Fatalf("withSession() = %v with the session %q open; requests %v", err, fake.session, fake.requests)
			}
		})
	}
}

// After the login the web answers 200 with a notice in place of each page.
func TestStatusAndUptimeRefuseANotice(t *testing.T) {
	t.Parallel()

	for name, run := range map[string]func(context.Context, *action.Request) error{"status": status, "uptime": uptime} {
		fake := newSharp(t)
		req, out := fake.request(t, "    password: "+testPassword+"\n")
		web := fake.server.Config.Handler
		fake.server.Config.Handler = http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			if request.Method != http.MethodGet || strings.HasPrefix(request.URL.Path, "/login") ||
				request.URL.RequestURI() == logoutPage {
				web.ServeHTTP(writer, request)

				return
			}

			writeText(writer, "<html><body><p>Another administrator is using the device.</p></body></html>")
		})

		err := run(t.Context(), req)
		if !errors.Is(err, errUnexpected) {
			t.Errorf("%s of a notice = %v\n%s", name, err, out.String())
		}
	}
}
