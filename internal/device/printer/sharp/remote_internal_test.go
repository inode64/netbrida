package sharp

import (
	"bytes"
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/uniform"
)

const (
	operationToken = "operation-token"
	// otherSetting and otherChoice are settings of the same form that remote-panel must send as they are.
	otherSetting = "ggt_checkbox(131)"
	otherChoice  = "ggt_select(60)"
)

// fakeRemote is the form of the operation settings, with the remote operation fields of a BP printer.
type fakeRemote struct {
	values map[string]string
	// options of the authority lists, which another numbering of the fields would not have.
	options []string
	// refuse answers a change with a message and keeps the settings.
	refuse bool
	posts  int
}

func newFakeRemote() *fakeRemote {
	return &fakeRemote{
		values: map[string]string{
			remoteField: forbidden, "ggt_select(75)": "0", specificField: forbidden, hostField: "",
			"ggt_select(78)": "0", serviceField: forbidden, "ggt_select(80)": "0",
		},
		options: []string{allowed, forbidden}, refuse: false, posts: 0,
	}
}

func (f *fakeRemote) serve(writer http.ResponseWriter, request *http.Request) {
	if request.Method != http.MethodPost {
		writeText(writer, f.page(""))

		return
	}

	f.posts++
	_ = request.ParseForm() //nolint:errcheck // A broken form keeps the settings.
	form := request.PostForm

	switch {
	case form.Get("token1") != operationToken || form.Get(actionField) != submitButton ||
		form.Get(ordinateField) != "0" || form.Get(otherSetting) != "1" || form.Get(otherChoice) != "2" ||
		form.Get("ggt_select(75)") != "0" || form.Get(hostField) != f.values[hostField]:
		writeText(writer, f.page(`<div class="errorMessage">The form was not sent as the browser sends it.</div>`))
	case f.refuse:
		writeText(writer, f.page(`<div class="errorMessage">The settings cannot be changed now.</div>`))
	default:
		for _, field := range remoteFields() {
			f.values[field[0]] = form.Get(field[0])
		}

		writeText(writer, f.page(""))
	}
}

func (f *fakeRemote) page(notice string) string {
	authority := func(name string) string {
		choices := make([]string, 0, len(f.options))

		for _, value := range f.options {
			label := map[string]string{allowed: "Allowed", forbidden: "Prohibited"}[value]

			mark := ""
			if f.values[name] == value {
				mark = ` selected="selected"`
			}

			choices = append(choices, `<option value="`+value+`"`+mark+`>`+label+`</option>`)
		}

		return `<select name="` + name + `">` + strings.Join(choices, "") + `</select>`
	}
	screen := func(name string) string {
		return `<select name="` + name + `"><option value="0" selected>PC and MFP</option>` +
			`<option value="1">PC only</option></select>`
	}

	return page("Operation Settings", notice+`<form name="`+operationForm+`" action="#" method="post">`+
		`<input type="checkbox" name="`+otherSetting+`" value="1" checked>`+
		`<select name="`+otherChoice+`"><option value="1">One</option><option value="2" selected>Two</option>`+
		`</select>Remote Software Operation:`+authority(remoteField)+screen("ggt_select(75)")+
		`Operation from Specific PC:`+authority(specificField)+
		`<input name="`+hostField+`" type="text" value="`+f.values[hostField]+`">`+screen("ggt_select(78)")+
		`Operation by User with Password:`+authority(serviceField)+screen("ggt_select(80)")+
		`<input type="hidden" name="action" value=""><input type="hidden" name="token1" value="`+operationToken+`">`+
		`<input type="hidden" name="ordinate" value="">`+
		`<input name="submitbtn" type="button" value="Submit(U)"></form>`)
}

// remoteRequest is a request to a fake printer with the operation settings and state, when not empty.
func remoteRequest(t *testing.T, state string) (*fakeSharp, *action.Request, *bytes.Buffer) {
	t.Helper()

	fake := newSharp(t)
	fake.remote = newFakeRemote()
	req, out := fake.request(t, "    password: "+testPassword+"\n")

	if state != "" {
		req.Args.Set(uniform.ParamState, state)
	}

	return fake, req, out
}

func TestRemotePanelShowsTheAuthoritiesAsThePrinterWordsThem(t *testing.T) {
	t.Parallel()

	fake, req, out := remoteRequest(t, "")
	fake.remote.values[hostField] = "pc1.example.invalid"

	err := remotePanel(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}

	want := "imp1: remote operation of the panel by VNC\n" +
		"  any PC              Prohibited\n" +
		"  specific PC         Prohibited, pc1.example.invalid\n" +
		"  user with password  Prohibited\n"
	if out.String() != want || fake.remote.posts != 0 {
		t.Fatalf("remote-panel posted %d times and showed\n%s\nwant\n%s", fake.remote.posts, out.String(), want)
	}
}

func TestRemotePanelEnableAllowsOnlyRemoteSoftwareOperation(t *testing.T) {
	t.Parallel()

	fake, req, out := remoteRequest(t, uniform.StateEnable)

	err := remotePanel(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}

	values := fake.remote.values
	if fake.remote.posts != 1 || values[remoteField] != allowed || values[specificField] != forbidden ||
		values[serviceField] != forbidden {
		t.Fatalf("enable posted %d times and left %v", fake.remote.posts, values)
	}

	if !strings.HasPrefix(out.String(), "imp1: remote operation of the panel by VNC enabled\n  any PC              "+
		"Allowed\n") {
		t.Fatalf("output %q", out.String())
	}
}

func TestRemotePanelDisableForbidsEveryAuthority(t *testing.T) {
	t.Parallel()

	fake, req, out := remoteRequest(t, uniform.StateDisable)
	fake.remote.values[remoteField], fake.remote.values[serviceField] = allowed, allowed

	err := remotePanel(t.Context(), req)
	if err != nil {
		t.Fatal(err)
	}

	for _, field := range remoteFields() {
		if fake.remote.values[field[0]] != forbidden {
			t.Fatalf("disable left %v", fake.remote.values)
		}
	}

	if !strings.HasPrefix(out.String(), "imp1: remote operation of the panel by VNC disabled\n") {
		t.Fatalf("output %q", out.String())
	}
}

func TestRemotePanelSetStateChangesNothing(t *testing.T) {
	t.Parallel()

	for _, state := range []string{uniform.StateEnable, uniform.StateDisable} {
		fake, req, out := remoteRequest(t, state)

		if state == uniform.StateEnable {
			fake.remote.values[remoteField] = allowed
		}

		err := remotePanel(t.Context(), req)
		if err != nil || fake.remote.posts != 0 {
			t.Fatalf("%s of a state already set: %v, %d posts", state, err, fake.remote.posts)
		}

		if !strings.HasPrefix(out.String(), "imp1: remote operation of the panel by VNC\n") {
			t.Fatalf("%s output %q", state, out.String())
		}
	}
}

func TestRemotePanelRefusals(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name, state string
		prepare     func(*fakeRemote)
		want        error
		message     string
		posts       int
	}{
		{
			name: "unknown state", state: "on", prepare: func(*fakeRemote) {}, want: action.ErrArguments,
			message: "show, enable or disable", posts: 0,
		},
		{
			name: "fields numbered otherwise", state: uniform.StateEnable,
			prepare: func(f *fakeRemote) { f.options = []string{"0", allowed, forbidden} }, want: errUnexpected,
			message: remoteField, posts: 0,
		},
		{
			name: "printer refuses", state: uniform.StateEnable, prepare: func(f *fakeRemote) { f.refuse = true },
			want: errRefused, message: "The settings cannot be changed now.", posts: 1,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			fake, req, _ := remoteRequest(t, test.state)
			test.prepare(fake.remote)

			err := remotePanel(t.Context(), req)
			if !errors.Is(err, test.want) || !strings.Contains(err.Error(), test.message) {
				t.Fatalf("remote-panel: %v; want %v with %q", err, test.want, test.message)
			}

			if fake.remote.posts != test.posts {
				t.Fatalf("remote-panel posted %d times; want %d", fake.remote.posts, test.posts)
			}
		})
	}
}

func TestRemotePanelNeedsAdminOnlyToChange(t *testing.T) {
	t.Parallel()

	spec := remoteSpec(nil)

	for state, want := range map[string]config.Level{
		"": config.LevelRead, uniform.StateShow: config.LevelRead,
		uniform.StateEnable: config.LevelAdmin, uniform.StateDisable: config.LevelAdmin,
	} {
		args := action.NewArgs()
		args.Set(uniform.ParamState, state)

		if needs := spec.Needs(args); needs != want {
			t.Fatalf("remote-panel --state %q needs %s; want %s", state, needs, want)
		}
	}
}
