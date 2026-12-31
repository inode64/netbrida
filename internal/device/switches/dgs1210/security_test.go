package dgs1210_test

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/switches"
)

const (
	// thisHost is the address the tests reach the fake from, and so the one the switch must trust first.
	thisHost    = "127.0.0.1"
	managerHost = "192.0.2.7"
	// ourCommunity is long enough for the output to hide it.
	ourCommunity = "Ro-Ours7"
	// Handlers security posts its forms to.
	communityHandler = "/iss/specific/SNMP_Community.js"
	ddpHandler       = "/iss/specific/Ddp.js"
	stormHandler     = "/iss/specific/BroadcastStorm.js"
	trustHandler     = "/iss/specific/TrustHost.js"
	systemHandler    = "/iss/specific/Sys.js"
	zoneHandler      = "/iss/specific/SNTPTimeZone.js"
	// Fields and values of the forms security posts.
	fieldFormName  = "FormName"
	fieldCommunity = "COMMUNITY_INDEX"
	fieldView      = "SECURITY_NAME"
	fieldAction    = "ACTION"
	readOnly       = "ReadOnly"
	readWrite      = "ReadWrite"
	deleteAction   = "Delete"
	// securityName and timeName are functions these tests run.
	securityName = "security"
	timeName     = "time"
)

// securityState is what security reads and changes on the fake: the SNMP communities as name and view, DDP,
// broadcast storm control and Trusted Host. The name of the switch and its time zone go through the same forms.
type securityState struct {
	ddp, storm, name, zone string
	// ignore names a handler whose forms the fake drops, as a switch that refuses one without saying so.
	ignore      string
	communities [][2]string
	trusted     []string
	trustOn     bool
}

// newSecurityState is a switch as it leaves the factory: two communities, DDP on and Trusted Host off.
func newSecurityState() securityState {
	return securityState{
		ddp: "1", storm: "'0','0','Multicast & Broadcast','Broadcast Only'", ignore: "", name: "sw-test",
		zone: "", communities: [][2]string{{"public", readOnly}, {"private", readWrite}},
		trusted: nil, trustOn: false,
	}
}

// script answers the data scripts security reads. TrustHost.js names in LoginIP the address of the client, as
// the switch does, which is this host too.
func (s *securityState) script(name string) string {
	switch name {
	case "SNMP_Community.js":
		rows := make([]string, 0, len(s.communities))
		for _, row := range s.communities {
			rows = append(rows, "['"+row[0]+"','"+row[1]+"']")
		}

		return "var SNMP_Community = [" + strings.Join(rows, ",") + "];\n"
	case "SNTPTimeZone.js":
		return s.zone
	case "Ddp.js":
		return "var DDP_Status_Enable = '" + s.ddp + "';\n"
	case "BroadcastStorm.js":
		return "var Broadcast_Storm_Control = [" + s.storm + "];\n"
	case "TrustHost.js":
		rows := make([]string, 0, len(s.trusted))
		for _, host := range s.trusted {
			rows = append(rows, "['"+host+"','255.255.255.255']")
		}

		state := "0"
		if s.trustOn {
			state = "1"
		}

		return "var TrustHost_Enable = '" + state + "';\nvar TrustIP = [\n" + strings.Join(rows, ",\n") +
			"\n];\nvar LoginIP = '" + thisHost + "';\n"
	}

	return ""
}

// post applies a form security posts.
func (s *securityState) post(request *http.Request) {
	form := request.PostForm
	if request.URL.Path == s.ignore {
		return
	}

	switch request.URL.Path {
	case communityHandler:
		row := [2]string{form.Get(fieldCommunity), form.Get(fieldView)}
		if form.Get(fieldAction) == deleteAction {
			s.communities = slices.DeleteFunc(s.communities, func(have [2]string) bool { return have == row })
		} else {
			s.communities = append(s.communities, row)
		}
	case systemHandler:
		s.name = form.Get("sys")
	case zoneHandler:
		s.zone = "var TimeZone_Setting = [2,60,1,1,0];\nvar TimeZoneRpt_Table_Setting = [3,0,0,2,0,10,0,0,3,0];\n"
	case ddpHandler:
		s.ddp = form.Get("ddp_setting")
	case stormHandler:
		s.storm = "'" + form.Get("B1") + "','" + form.Get("BcastEnabled") + "','" + form.Get("S1") + "'"
	case trustHandler:
		if form.Get(fieldFormName) == "TrustedHostEnable" {
			s.trustOn = form.Get("trusthosttype") == "1"
		} else {
			s.trusted = append(s.trusted, form.Get("ipv4"))
		}
	}
}

// ignoring makes the fake drop the forms posted to handler.
func (f *fakeSwitch) ignoring(handler string) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.security.ignore = handler
}

// securityNow returns a copy of the security state of the fake.
func (f *fakeSwitch) securityNow() securityState {
	f.mu.Lock()
	defer f.mu.Unlock()

	state := f.security
	state.communities = slices.Clone(state.communities)
	state.trusted = slices.Clone(state.trusted)

	return state
}

// setupSecurity is setup with what security needs: our community, this host and global.management.
func setupSecurity(t *testing.T, host string, management ...string) (*config.Config, *action.Catalog) {
	t.Helper()

	cfg, catalog := setup(t, host)
	cfg.Global.SNMP.Community = ourCommunity
	cfg.Global.Server = thisHost
	cfg.Global.Management = management

	return cfg, catalog
}

func TestSecurityKeepsOnlyOurCommunityAndTrustsTheManagers(t *testing.T) {
	t.Parallel()

	fake, server := newFakeSwitch(t, "Current1")
	cfg, catalog := setupSecurity(t, hostOf(server), thisHost, managerHost)

	output, err := run(t, cfg, catalog, securityName, action.NewArgs())
	if err != nil {
		t.Fatalf("security: %v\n%s", err, output)
	}

	state := fake.securityNow()
	if want := [][2]string{{ourCommunity, readOnly}}; !slices.Equal(state.communities, want) {
		t.Errorf("communities %v; want %v", state.communities, want)
	}

	if state.ddp != "2" || state.storm != "'1','3','10240'" || !state.trustOn ||
		!slices.Equal(state.trusted, []string{thisHost, managerHost}) {
		t.Errorf("DDP %s, storm control [%s], Trusted Host %v %v", state.ddp, state.storm, state.trustOn,
			state.trusted)
	}

	// Ours is added first; the factory ones go by name and view.
	posted := fake.posted(communityHandler)
	if len(posted) != 3 {
		t.Fatalf("community forms %v; want an addition and two deletions", posted)
	}

	fields(t, posted[0], map[string]string{
		fieldCommunity: ourCommunity, fieldView: readOnly, "applybutton": "Add",
	}, fieldAction)
	fields(t, posted[1], map[string]string{
		fieldCommunity: "public", fieldView: readOnly, fieldAction: deleteAction,
	})
	fields(t, posted[2], map[string]string{
		fieldCommunity: "private", fieldView: readWrite, fieldAction: deleteAction,
	})

	logouts, saves, _ := fake.state()
	if saves != 1 || logouts != 1 || strings.Contains(output, ourCommunity) {
		t.Fatalf("saves %d, logouts %d, output %q", saves, logouts, output)
	}

	// Other devices may still take the communities this switch had.
	if strings.Contains(output, "public") || strings.Contains(output, "private") ||
		!strings.Contains(output, "SNMP delete <COMMUNITY> (ReadWrite)") {
		t.Fatalf("security shows the communities of the switch: %q", output)
	}
}

// The switch cuts off every address Trusted Host lacks: when this host is not listed after its form, security
// stops before the next one would lock it out. LoginIP names this host as well and must not count.
func TestSecurityStopsWhenThisHostIsNotTrusted(t *testing.T) {
	t.Parallel()

	fake, server := newFakeSwitch(t, "Current1")
	fake.ignoring(trustHandler)

	cfg, catalog := setupSecurity(t, hostOf(server), thisHost, managerHost)

	_, err := run(t, cfg, catalog, securityName, action.NewArgs())
	if !errors.Is(err, switches.ErrUnexpected) {
		t.Fatalf("security with Trusted Host refusing this host error = %v; want ErrUnexpected", err)
	}

	posted := fake.posted(trustHandler)
	if len(posted) != 2 {
		t.Fatalf("Trusted Host forms %v; want it turned on and this host added, nothing more", posted)
	}

	fields(t, posted[0], map[string]string{fieldFormName: "TrustedHostEnable", "trusthosttype": "1"})
	fields(t, posted[1], map[string]string{fieldFormName: "formAddHost", "ipv4": thisHost})

	_, saves, _ := fake.state()
	if saves != 0 {
		t.Fatalf("saves %d after a failed security; want none", saves)
	}
}

// Trusted Host with an empty list keeps this host out as well, so a run cancelled once it is on still adds it.
func TestSecurityTrustsThisHostWhenCancelled(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	fake := newFake(t, "Current1")
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		fake.serve(writer, request)

		if fake.securityNow().trustOn {
			cancel()
		}
	}))
	t.Cleanup(server.Close)

	cfg, catalog := setupSecurity(t, hostOf(server), thisHost, managerHost)

	err := catalog.Run(ctx, &action.Invocation{
		Progress: nil, Access: nil, Config: cfg, Out: io.Discard, Args: action.NewArgs(), Device: "sw1",
		Function: securityName, Limit: config.LevelAdmin,
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled security error = %v; want context.Canceled", err)
	}

	if state := fake.securityNow(); !state.trustOn || !slices.Contains(state.trusted, thisHost) {
		t.Fatalf("after a cancelled security Trusted Host is on: %v, with %v", state.trustOn, state.trusted)
	}
}

// newForgetfulSwitch is newFakeSwitch without the answer number lost, from 0, of those given with Trusted Host on.
func newForgetfulSwitch(t *testing.T, lost int) (*fakeSwitch, *httptest.Server) {
	t.Helper()

	fake := newFake(t, "Current1")

	var answers atomic.Int64

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		fake.serve(writer, request)

		if !fake.securityNow().trustOn {
			return
		}

		if answers.Add(1) == int64(lost)+1 {
			panic(http.ErrAbortHandler)
		}
	}))
	t.Cleanup(server.Close)

	return fake, server
}

// The same goes for a run that loses one answer once Trusted Host is on: to the form that turns it on, whose error
// the run reports without saving, or to one of the four requests that add this host.
func TestSecurityTrustsThisHostWhenAnAnswerIsLost(t *testing.T) {
	t.Parallel()

	for lost := range 5 {
		t.Run(strconv.Itoa(lost), func(t *testing.T) {
			t.Parallel()

			fake, server := newForgetfulSwitch(t, lost)
			cfg, catalog := setupSecurity(t, hostOf(server), thisHost, managerHost)
			_, err := run(t, cfg, catalog, securityName, action.NewArgs())
			_, saves, _ := fake.state()

			if lost == 0 && (!errors.Is(err, io.EOF) || saves != 0) || lost > 0 && (err != nil || saves != 1) {
				t.Errorf("security error = %v after %d saves", err, saves)
			}

			if state := fake.securityNow(); !state.trustOn || !slices.Contains(state.trusted, thisHost) {
				t.Errorf("Trusted Host is on: %v, with %v", state.trustOn, state.trusted)
			}
		})
	}
}

// Deleting the factory communities while ours is missing would leave no community this host can read.
func TestSecurityKeepsTheCommunitiesWhenOursIsNotAdded(t *testing.T) {
	t.Parallel()

	fake, server := newFakeSwitch(t, "Current1")
	fake.ignoring(communityHandler)

	cfg, catalog := setupSecurity(t, hostOf(server), thisHost, managerHost)

	_, err := run(t, cfg, catalog, securityName, action.NewArgs())
	if !errors.Is(err, switches.ErrUnexpected) {
		t.Fatalf("security with the community refused error = %v; want ErrUnexpected", err)
	}

	if posted := fake.posted(communityHandler); len(posted) != 1 || posted[0].Get("applybutton") != "Add" {
		t.Fatalf("community forms %v; want only the addition", posted)
	}

	_, saves, _ := fake.state()
	if ddp := fake.posted(ddpHandler); len(ddp) != 0 || saves != 0 {
		t.Fatalf("after the refused community: DDP forms %v, saves %d; want none", ddp, saves)
	}
}

// Trusted Host keeps out whoever is not listed, so this host must be the first one added; security checks that
// before it connects.
func TestSecurityNeedsThisHostFirstInManagement(t *testing.T) {
	t.Parallel()

	for name, management := range map[string][]string{
		"empty":            nil,
		"this host second": {managerHost, thisHost},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			var requests atomic.Int32

			server := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
				requests.Add(1)
			}))
			t.Cleanup(server.Close)

			cfg, catalog := setupSecurity(t, hostOf(server), management...)

			_, err := run(t, cfg, catalog, securityName, action.NewArgs())
			if !errors.Is(err, action.ErrArguments) || requests.Load() != 0 {
				t.Fatalf("security with management %v error = %v after %d requests; want ErrArguments and none",
					management, err, requests.Load())
			}
		})
	}
}

// configure names the switch keeping the location and session timeout the same form carries, and turns syslog
// on before it sends the server: with syslog off the web disables the server fields.
func TestConfigureNamesTheSwitchAndSendsSyslogHere(t *testing.T) {
	t.Parallel()

	fake, server := newFakeSwitch(t, "Current1")
	cfg, catalog := setup(t, hostOf(server))
	cfg.Global.Server = thisHost

	args := action.NewArgs()
	args.Set(switches.ParamName, "sw lab")
	args.Set(switches.ParamSyslogLevel, 4)

	output, err := run(t, cfg, catalog, "configure", args)
	if err != nil {
		t.Fatalf("configure: %v\n%s", err, output)
	}

	system := fake.posted(systemHandler)
	if len(system) != 1 {
		t.Fatalf("system forms %v; want one", system)
	}

	fields(t, system[0], map[string]string{fieldFormName: "sys_set", "sys": "sw lab", "loc": "Lab", "SysTimeout": "5"})

	syslog := fake.posted("/iss/specific/SystemLogSetting.js")
	if len(syslog) != 2 {
		t.Fatalf("syslog forms %v; want the state, then the server", syslog)
	}

	fields(t, syslog[0], map[string]string{fieldFormName: "formSystemlogstate", "SyslogState": "1"})
	fields(t, syslog[1], map[string]string{
		fieldFormName: "formsystemlog", "DesIP": thisHost, "Tlog": "4", "UP": "514", "Time_Stamp": "1",
	})

	_, saves, _ := fake.state()
	if saves != 1 {
		t.Fatalf("saves %d; want one", saves)
	}
}

func TestSecurityTellsWhatTheSwitchKept(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		prepare func(*fakeSwitch)
		want    string
	}{
		"our community read-write": {
			prepare: func(fake *fakeSwitch) { fake.security.communities = [][2]string{{ourCommunity, readWrite}} },
			want:    "communities other than",
		},
		"discovery on":      {prepare: func(fake *fakeSwitch) { fake.ignoring(ddpHandler) }, want: "DDP is still on"},
		"storm control off": {prepare: func(fake *fakeSwitch) { fake.ignoring(stormHandler) }, want: "still off"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			fake, server := newFakeSwitch(t, "Current1")
			test.prepare(fake)

			cfg, catalog := setupSecurity(t, hostOf(server), thisHost, managerHost)
			output, err := run(t, cfg, catalog, securityName, action.NewArgs())

			_, saves, _ := fake.state()
			if err == nil || !errors.Is(err, switches.ErrUnexpected) || !strings.Contains(err.Error(), test.want) ||
				saves != 0 {
				t.Fatalf("security = %v after %d saves; output:\n%s", err, saves, output)
			}
		})
	}
}

func TestSecurityTellsACommunityItCouldNotDelete(t *testing.T) {
	t.Parallel()

	fake := newFake(t, "Current1")
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path == communityHandler && request.PostFormValue(fieldAction) == deleteAction {
			writer.WriteHeader(http.StatusInternalServerError)

			return
		}

		fake.serve(writer, request)
	}))
	t.Cleanup(server.Close)

	cfg, catalog := setupSecurity(t, hostOf(server), thisHost, managerHost)

	output, err := run(t, cfg, catalog, securityName, action.NewArgs())
	if !errors.Is(err, switches.ErrUnexpected) {
		t.Fatalf("security = %v and leaves %v; output:\n%s", err, fake.securityNow().communities, output)
	}
}

// A switch answers 200 to a form it drops, so what it has afterwards tells: nothing is saved when it is not what was
// asked for.
func TestNothingIsSavedWhenTheSwitchKeepsItsValues(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		function, ignored, want string
	}{
		{function: "configure", ignored: systemHandler, want: "did not take the name sw-lab"},
		{function: timeName, ignored: systemHandler, want: "did not take the name sw-lab"},
		{function: timeName, ignored: zoneHandler, want: "did not take the time zone"},
		{function: securityName, ignored: trustHandler, want: "Trusted Host is still off"},
	} {
		t.Run(test.function+" "+test.ignored, func(t *testing.T) {
			t.Parallel()

			fake, server := newFakeSwitch(t, "Current1")
			fake.security.trusted = []string{thisHost, managerHost}
			fake.ignoring(test.ignored)

			cfg, catalog := setupSecurity(t, hostOf(server), thisHost, managerHost)

			args := action.NewArgs()
			if test.function != securityName {
				args.Set(switches.ParamName, "sw-lab")
			}

			output, err := run(t, cfg, catalog, test.function, args)
			if err == nil || !errors.Is(err, switches.ErrUnexpected) || !strings.Contains(err.Error(), test.want) {
				t.Fatalf("%s = %v; want %q\n%s", test.function, err, test.want, output)
			}

			if _, saves, _ := fake.state(); saves != 0 {
				t.Fatalf("%d saves of a refused change", saves)
			}
		})
	}
}

// What the switch has of these forms is not compared: its HTTP status is all that tells a refusal.
func TestNothingIsSavedAfterARefusedForm(t *testing.T) {
	t.Parallel()

	for function, handler := range map[string]string{
		"configure": "/iss/specific/SystemLogSetting.js", timeName: "/iss/specific/SNTPTimeSet.js",
	} {
		t.Run(function, func(t *testing.T) {
			t.Parallel()

			fake, _ := newFakeSwitch(t, "Current1")
			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				if request.Method == http.MethodPost && request.URL.Path == handler {
					writer.WriteHeader(http.StatusInternalServerError)

					return
				}

				fake.serve(writer, request)
			}))
			t.Cleanup(server.Close)

			cfg, catalog := setupSecurity(t, hostOf(server), thisHost)
			args := action.NewArgs()
			args.Set(switches.ParamName, "sw-lab")

			output, err := run(t, cfg, catalog, function, args)
			if _, saves, _ := fake.state(); err == nil || !errors.Is(err, switches.ErrUnexpected) || saves != 0 {
				t.Fatalf("%s with a refused form = %v with %d saves; want ErrUnexpected and none\n%s", function, err,
					saves, output)
			}
		})
	}
}

func TestTimeChecksTheZoneAndSaves(t *testing.T) {
	t.Parallel()

	fake, server := newFakeSwitch(t, "Current1")
	cfg, catalog := setupSecurity(t, hostOf(server), thisHost)

	output, err := run(t, cfg, catalog, timeName, action.NewArgs())
	if _, saves, _ := fake.state(); err != nil || saves != 1 {
		t.Fatalf("time = %v with %d saves\n%s", err, saves, output)
	}
}
