package action_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strings"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/secret"
)

var errWork = errors.New("work failed")

const (
	showName    = "show"
	setName     = "set"
	consoleName = "console"
	rebootName  = "reboot"
	aliveName   = "alive"
	webKind     = "web"
)

// pool stands for a device: it counts the sessions opened and closed, and fails the next works on request.
type pool struct {
	// logout tells that a session asks to log out, which takes until loggedOut is closed; nil for at once.
	logout, loggedOut chan struct{}
	sessions          []*fakeSession
	opened            int
	closed            int
	failures          int
	resolved          int
	mu                sync.Mutex
}

type fakeSession struct {
	pool   *pool
	token  string
	closed bool
	dead   bool
}

func (s *fakeSession) Close(context.Context) error {
	if s.pool.logout != nil {
		close(s.pool.logout)
		<-s.pool.loggedOut
	}

	s.pool.mu.Lock()
	defer s.pool.mu.Unlock()

	if !s.closed {
		s.closed = true
		s.pool.closed++
	}

	return nil
}

// checkedSession is a session that can tell whether the device still takes it.
type checkedSession struct {
	fakeSession
}

func (s *checkedSession) Alive(context.Context) bool {
	s.pool.mu.Lock()
	defer s.pool.mu.Unlock()

	return !s.dead
}

// register opens session on the device, with a token the run hides as a login does.
func (p *pool) register(req *action.Request, session *fakeSession) {
	p.mu.Lock()
	defer p.mu.Unlock()

	p.opened++
	session.pool, session.token = p, fmt.Sprintf("token-%d", p.opened)
	p.sessions = append(p.sessions, session)

	req.Masker.Add(session.token, "<TOKEN>")
}

// work shows the token of the session, which the output must hide, and fails while failures last.
func (p *pool) work(req *action.Request, session *fakeSession) error {
	req.Printf("with %s", session.token)

	p.mu.Lock()
	defer p.mu.Unlock()

	if p.failures > 0 {
		p.failures--

		return errWork
	}

	return nil
}

func (p *pool) counts() (int, int) {
	p.mu.Lock()
	defer p.mu.Unlock()

	return p.opened, p.closed
}

func (p *pool) spec(name, kind string, level config.Level) *action.Spec {
	return &action.Spec{
		Kind: config.KindSwitch, Name: name, Summary: name, Families: nil, Params: nil, Change: nil, Level: level,
		Run: func(ctx context.Context, req *action.Request) error {
			if name == checkName {
				req.Release(ctx)
			}

			return action.Keep(ctx, req, kind, func(context.Context) (*fakeSession, error) {
				session := new(fakeSession)
				p.register(req, session)

				return session, nil
			}, func(session *fakeSession) error { return p.work(req, session) })
		},
	}
}

func (p *pool) checkedSpec() *action.Spec {
	return &action.Spec{
		Kind: config.KindSwitch, Name: aliveName, Summary: aliveName, Families: nil, Params: nil, Change: nil,
		Level: config.LevelRead,
		Run: func(ctx context.Context, req *action.Request) error {
			return action.Keep(ctx, req, webKind, func(context.Context) (*checkedSession, error) {
				session := new(checkedSession)
				p.register(req, &session.fakeSession)

				return session, nil
			}, func(session *checkedSession) error { return p.work(req, &session.fakeSession) })
		},
	}
}

// bench is a catalog and the configuration its runs share, as one process reads it once.
type bench struct {
	catalog *action.Catalog
	cfg     *config.Config
}

func sessionCatalog(t *testing.T, device *pool, idle, age time.Duration) *bench {
	t.Helper()

	catalog, err := action.NewCatalog([]action.Kind{{
		Resolve: func(context.Context, *config.Config, string, *config.Device) (string, error) {
			device.mu.Lock()
			defer device.mu.Unlock()

			device.resolved++

			return famA, nil
		},
		Kind: config.KindSwitch, Families: []string{famA},
	}}, []*action.Spec{
		device.spec(showName, webKind, config.LevelRead), device.spec(setName, webKind, config.LevelWrite),
		device.spec(consoleName, consoleName, config.LevelRead),
		device.spec(rebootName, webKind, config.LevelAdmin), device.spec(checkName, webKind, config.LevelRead),
		device.checkedSpec(),
	})
	if err != nil {
		t.Fatal(err)
	}

	if idle > 0 {
		catalog.KeepSessions(idle, age)
		t.Cleanup(func() { catalog.CloseSessions(context.Background()) })
	}

	return &bench{catalog: catalog, cfg: testConfig(t)}
}

func runOn(t *testing.T, catalog *bench, function string) (string, error) {
	t.Helper()

	var out bytes.Buffer

	err := catalog.catalog.Run(t.Context(), &action.Invocation{
		Config: catalog.cfg, Out: &out, Progress: nil, Access: nil, Args: action.NewArgs(), Device: device,
		Function: function, Limit: config.LevelAdmin,
	})

	return out.String(), err
}

func mustRun(t *testing.T, catalog *bench, function string) string {
	t.Helper()

	output, err := runOn(t, catalog, function)
	if err != nil {
		t.Fatalf("%s: %v", function, err)
	}

	return output
}

func wantCounts(t *testing.T, device *pool, opened, closed int, when string) {
	t.Helper()

	gotOpened, gotClosed := device.counts()
	if gotOpened != opened || gotClosed != closed {
		t.Fatalf("%s: %d sessions opened and %d closed; want %d and %d", when, gotOpened, gotClosed, opened, closed)
	}
}

func TestKeptSessionServesTheNextRunsOfItsKind(t *testing.T) {
	t.Parallel()

	device := new(pool)
	catalog := sessionCatalog(t, device, time.Minute, time.Hour)

	mustRun(t, catalog, showName)

	// The token was hidden in the first run; the next one, which never sees it registered, hides it too.
	if output := mustRun(t, catalog, setName); output != "with <TOKEN>\n" {
		t.Fatalf("second run output = %q", output)
	}

	wantCounts(t, device, 1, 0, "show and set")

	mustRun(t, catalog, consoleName)
	wantCounts(t, device, 2, 1, "a console after the web")

	// A configuration read again may give the device another address or password.
	catalog.cfg = testConfig(t)

	mustRun(t, catalog, consoleName)
	wantCounts(t, device, 3, 2, "a console after reading the configuration again")

	catalog.catalog.CloseSessions(t.Context())
	wantCounts(t, device, 3, 3, "close")

	if device.resolved != 2 {
		t.Fatalf("family resolved %d times; want once per configuration while sessions are kept", device.resolved)
	}
}

func TestRunsLogOutWithoutKeepingSessions(t *testing.T) {
	t.Parallel()

	device := new(pool)
	catalog := sessionCatalog(t, device, 0, 0)

	mustRun(t, catalog, showName)
	mustRun(t, catalog, showName)
	wantCounts(t, device, 2, 2, "two runs")
}

func TestAdminRunsAndChecksLogInThemselves(t *testing.T) {
	t.Parallel()

	device := new(pool)
	catalog := sessionCatalog(t, device, time.Minute, time.Hour)

	mustRun(t, catalog, showName)
	mustRun(t, catalog, rebootName)
	wantCounts(t, device, 2, 2, "a reboot after show")

	mustRun(t, catalog, showName)
	mustRun(t, catalog, checkName)
	wantCounts(t, device, 4, 3, "a check after show")
}

func TestFailedWorkLogsOutAndReadsTryOnce(t *testing.T) {
	t.Parallel()

	device := new(pool)
	catalog := sessionCatalog(t, device, time.Minute, time.Hour)

	mustRun(t, catalog, showName)

	device.failures = 1

	_, err := runOn(t, catalog, setName)
	if !errors.Is(err, errWork) || !strings.Contains(err.Error(), "earlier call") {
		t.Fatalf("set with a dead session error = %v", err)
	}

	wantCounts(t, device, 1, 1, "a failed change")

	// A read that fails with a kept session reads again with a new one.
	mustRun(t, catalog, showName)

	device.failures = 1

	mustRun(t, catalog, showName)
	wantCounts(t, device, 3, 2, "a read retried")

	// A read that fails with its own session is not retried.
	catalog.catalog.CloseSessions(t.Context())

	device.failures = 1

	_, err = runOn(t, catalog, showName)
	if !errors.Is(err, errWork) {
		t.Fatalf("failed read error = %v", err)
	}

	wantCounts(t, device, 4, 4, "a failed read")
}

func TestKeptSessionsExpire(t *testing.T) {
	t.Parallel()
	synctest.Test(t, func(t *testing.T) {
		device := new(pool)
		catalog := sessionCatalog(t, device, time.Minute, time.Hour)
		mustRun(t, catalog, showName)
		synctest.Sleep(59 * time.Second)
		wantCounts(t, device, 1, 0, "before idle expiry")
		mustRun(t, catalog, showName)
		synctest.Sleep(59 * time.Second)
		wantCounts(t, device, 1, 0, "use renews idle expiry")
		synctest.Sleep(time.Second)
		wantCounts(t, device, 1, 1, "idle expiry")

		old := sessionCatalog(t, device, time.Hour, time.Minute)
		mustRun(t, old, showName)
		time.Sleep(time.Minute + time.Nanosecond)
		mustRun(t, old, showName)
		wantCounts(t, device, 3, 2, "maximum age despite a longer idle timeout")
	})
}

// The process ends while the device still logs out a session that has just expired.
func TestCloseSessionsWaitsForAnExpiringSession(t *testing.T) {
	t.Parallel()

	device := new(pool)
	device.logout, device.loggedOut = make(chan struct{}), make(chan struct{})
	catalog := sessionCatalog(t, device, time.Nanosecond, time.Hour)

	mustRun(t, catalog, showName)
	<-device.logout

	go close(device.loggedOut)

	catalog.catalog.CloseSessions(t.Context())
	wantCounts(t, device, 1, 1, "close")
}

func TestDeadSessionsAreNotTaken(t *testing.T) {
	t.Parallel()

	device := new(pool)
	catalog := sessionCatalog(t, device, time.Minute, time.Hour)

	mustRun(t, catalog, aliveName)
	mustRun(t, catalog, aliveName)
	wantCounts(t, device, 1, 0, "a live session")

	device.mu.Lock()
	device.sessions[0].dead = true
	device.mu.Unlock()

	mustRun(t, catalog, aliveName)
	wantCounts(t, device, 2, 1, "a dead session")
}

func TestRunsReportProgressAndAccess(t *testing.T) {
	t.Parallel()

	var lines []string

	cfg, err := config.Parse([]byte("global:\n  user: admin\n  password: Secret123\ndevices:\n" +
		"  sw1:\n    address: 192.0.2.1\n    type: switch\n  sw2:\n    address: 192.0.2.2\n    type: switch\n"))
	if err != nil {
		t.Fatal(err)
	}

	catalog := testCatalog(t, &action.Spec{
		Kind: config.KindNetwork, Name: "list", Summary: "List.", Families: nil, Params: nil, Change: nil,
		Level: config.LevelRead,
		Run: func(ctx context.Context, req *action.Request) error {
			for _, name := range req.Config.Names() {
				entry, _ := req.Config.Device(name)         //nolint:errcheck // The names come from the configuration.
				family, _ := req.FamilyOf(ctx, name, entry) //nolint:errcheck // The resolver does not fail.
				req.Printf("%s %s %t", name, family, req.Reads(entry))
			}

			req.Masker.Add("Secret123", "<PASSWORD>")
			req.Statusf("status of %s", "Secret123")

			return nil
		},
	})

	var out bytes.Buffer

	err = catalog.Run(t.Context(), &action.Invocation{
		Config: cfg, Out: &out, Args: action.NewArgs(), Device: "", Function: "list", Limit: config.LevelRead,
		Progress: func(line string) { lines = append(lines, line) },
		Access: func(entry *config.Device) config.Level {
			if entry.Address == "192.0.2.2" {
				return config.LevelNone
			}

			return config.LevelRead
		},
	})
	if err != nil {
		t.Fatal(err)
	}

	// Status lines reach the client masked, and not the output.
	if out.String() != "sw1 fam-b true\nsw2 fam-b false\n" ||
		strings.Join(lines, "|") != "sw1 fam-b true|sw2 fam-b false|status of <PASSWORD>" {
		t.Fatalf("output %q, progress %q", out.String(), lines)
	}
}

// endedSession records whether the context of its logout had already ended.
type endedSession struct {
	ended error
}

func (s *endedSession) Close(ctx context.Context) error {
	s.ended = ctx.Err()

	return nil
}

// A run cancelled during its work, by Ctrl-C or by the MCP client, still logs out: a logout sent with the
// ended context never leaves this host, and the device keeps the session until its own timeout.
func TestCancelledRunStillLogsOut(t *testing.T) {
	t.Parallel()

	cfg, err := config.Parse([]byte("devices: {}\n"))
	if err != nil {
		t.Fatal(err)
	}

	ctx, cancel := context.WithCancel(t.Context())
	session := &endedSession{ended: nil}
	req := action.NewRequest(cfg, "sw1", nil, action.NewArgs(), secret.NewMasker(io.Discard))

	err = action.Keep(ctx, req, webKind, func(context.Context) (*endedSession, error) { return session, nil },
		func(*endedSession) error {
			cancel()

			return ctx.Err()
		})
	if !errors.Is(err, context.Canceled) || session.ended != nil {
		t.Fatalf("Keep() = %v, logout context ended: %v; want the cancel and a live logout", err, session.ended)
	}
}
