package action

import (
	"context"
	"errors"
	"fmt"
	"io"
	"sync"
	"time"

	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/secret"
)

// Session is a logged-in session with a device, which a process that lives on, such as the MCP server, may
// keep for the next run instead of logging in again: some devices lock their console or their web after a
// few logins.
type Session interface {
	// Close logs out.
	Close(ctx context.Context) error
}

// Checker is a Session that can tell, with one cheap exchange, whether the device still takes it.
type Checker interface {
	Alive(ctx context.Context) bool
}

const (
	// closeTimeout bounds a logout, which may come after the run ended, and that of a session nobody waits for,
	// such as one that expired.
	closeTimeout = 10 * time.Second
	// aliveTimeout bounds the check of a kept session: a device that rebooted may leave the connection
	// half open, and a new login is faster than waiting for it.
	aliveTimeout = 5 * time.Second
)

// ErrLogout marks a logout that failed after the work succeeded, which a caller may report and go on.
var ErrLogout = errors.New("logout failed")

// kept is a session left by a run for the next one on the same device.
type kept struct {
	session Session
	// secrets holds the tokens the session carries, which the output of the next run must hide too.
	secrets *secret.Masker
	timer   *time.Timer
	// device is the definition the session was opened for: after the configuration is read again, a device
	// whose address or credentials may have changed logs in anew.
	device *config.Device
	opened time.Time
	kind   string
}

// resolved is the family found for a device definition.
type resolved struct {
	device *config.Device
	family string
}

// sessions keeps at most one session per device: a device that allows a single management session must
// not find this host holding a web session while a run needs its console.
type sessions struct {
	entries map[string]*kept
	// families holds the family resolved for each device: some switches answer the web root of a host
	// they keep a session for with their menu instead of the login page that tells their family.
	families map[string]resolved
	// lock is the device lock of the catalog, which an expiry takes so that it never logs out a session
	// while a run uses the device.
	lock func(device string) *sync.Mutex
	mu   sync.Mutex
	// idle is how long a session may wait unused, below the idle timeout of the devices; age is how long
	// it may live at all.
	idle, age time.Duration
}

// KeepSessions makes runs leave their sessions for the next run on the same device while they are fresh:
// unused for less than idle and opened less than age ago. Without it, the command line, every run logs out.
func (c *Catalog) KeepSessions(idle, age time.Duration) {
	c.sessions = &sessions{
		entries: map[string]*kept{}, families: map[string]resolved{}, lock: c.lock, mu: sync.Mutex{},
		idle: idle, age: age,
	}
}

// CloseSessions logs out every kept session, as the process ends.
func (c *Catalog) CloseSessions(ctx context.Context) {
	if c.sessions == nil {
		return
	}

	c.sessions.mu.Lock()

	devices := make([]string, 0, len(c.sessions.entries))
	for device := range c.sessions.entries {
		devices = append(devices, device)
	}

	c.sessions.mu.Unlock()

	for _, device := range devices {
		lock := c.lock(device)
		lock.Lock()
		c.sessions.drop(ctx, device)
		lock.Unlock()
	}
}

// Keep runs work with a logged-in session of kind, such as "web" or "console", with the device of req. When
// runs keep sessions it takes the one the last run left if it is of kind, fresh and, when it can tell, still
// taken by the device; else it logs in with open. Afterwards it leaves the session for the next run, unless
// work failed, the run changes the device at admin level (a reboot or a restore ends sessions) or runs do
// not keep sessions: then it logs out.
func Keep[S Session](
	ctx context.Context, req *Request, kind string, open func(context.Context) (S, error), work func(S) error,
) error {
	session, opened, reused := req.take[S](ctx, kind)
	if !reused {
		var err error

		session, err = open(ctx)
		if err != nil {
			return err
		}

		opened = time.Now()
	}

	err := work(session)
	if err != nil && reused && req.needs <= config.LevelBackup && ctx.Err() == nil {
		// The device may have dropped the session, as on a reboot nobody told this host about; reading, or
		// copying a backup, again with a new one is harmless. The store is empty now, so this call logs in.
		closeQuietly(ctx, session)

		return Keep(ctx, req, kind, open, work)
	}

	if err == nil && req.sessions != nil && req.needs < config.LevelAdmin {
		req.sessions.put(ctx, req, kind, session, opened)

		return nil
	}

	return logout(ctx, session, reused, err)
}

// logout ends a session that is not kept, reporting the work error first. It logs out also when ctx has
// ended, as in a cancelled run, for the device to free the slot sooner than at its timeout.
func logout(ctx context.Context, session Session, reused bool, err error) error {
	closed := Logout(ctx, err, session.Close)
	if err != nil && reused {
		return fmt.Errorf("%w (with the session an earlier call left open; the next call logs in again)", err)
	}

	return closed
}

// Logout ends a session with end after work that returned err, also when ctx ended, since a device may take few
// sessions. It returns err, or ErrLogout when only the logout failed.
func Logout(ctx context.Context, err error, end func(context.Context) error) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), closeTimeout)
	defer cancel()

	endErr := end(ctx)
	if err == nil && endErr != nil {
		return fmt.Errorf("%w: %w", ErrLogout, endErr)
	}

	return err
}

// take returns the session the last run left on the device, if it serves a run of kind; a session that does
// not is logged out, so the device never holds two from this host.
//
//nolint:ireturn // S is the concrete session type of the caller, as open returns it.
func (r *Request) take[S Session](ctx context.Context, kind string) (S, time.Time, bool) {
	var none S

	if r.sessions == nil {
		return none, time.Time{}, false
	}

	entry := r.sessions.remove(r.Name)
	if entry == nil {
		return none, time.Time{}, false
	}

	session, typed := entry.session.(S)
	if !typed || entry.kind != kind || entry.device != r.Device || time.Since(entry.opened) > r.sessions.age ||
		!alive(ctx, entry.session) {
		closeQuietly(ctx, entry.session)

		return none, time.Time{}, false
	}

	entry.secrets.Share(r.Masker)

	return session, entry.opened, true
}

// Release logs out the session a run left on the device of req, for a run that must log in itself, such as
// check, which tests the credentials, or one that changes the device at admin level.
func (r *Request) Release(ctx context.Context) {
	if r.sessions != nil && r.Name != "" {
		r.sessions.drop(ctx, r.Name)
	}
}

func (s *sessions) put(ctx context.Context, req *Request, kind string, session Session, opened time.Time) {
	secrets := secret.NewMasker(io.Discard)
	req.Masker.Share(secrets)

	entry := &kept{session: session, secrets: secrets, timer: nil, device: req.Device, opened: opened, kind: kind}
	device := req.Name

	s.mu.Lock()
	defer s.mu.Unlock()

	// The run ends before the timer fires: the expiry keeps the values of its context, not its end.
	idle := context.WithoutCancel(ctx)
	entry.timer = time.AfterFunc(s.idle, func() { s.expire(idle, device, entry) })
	s.entries[device] = entry
}

// remove takes the entry of device out of the store; its expiry no longer applies.
func (s *sessions) remove(device string) *kept {
	s.mu.Lock()
	defer s.mu.Unlock()

	entry := s.entries[device]
	if entry != nil {
		entry.timer.Stop()
		delete(s.entries, device)
	}

	return entry
}

// drop logs out the session left on device, if any; the caller holds the device lock.
func (s *sessions) drop(ctx context.Context, device string) {
	entry := s.remove(device)
	if entry != nil {
		closeQuietly(ctx, entry.session)
	}
}

// expire logs out entry once it has waited idle, unless a run took it meanwhile.
func (s *sessions) expire(ctx context.Context, device string, entry *kept) {
	lock := s.lock(device)
	lock.Lock()
	defer lock.Unlock()

	s.mu.Lock()
	current := s.entries[device]
	s.mu.Unlock()

	// It stays in the store until the device logged it out, for CloseSessions to wait for that too.
	if current == entry {
		closeQuietly(ctx, entry.session)
		s.remove(device)
	}
}

// alive asks a session that can tell whether the device still takes it; one that cannot is trusted while
// fresh, and a read that fails with it logs in again.
func alive(ctx context.Context, session Session) bool {
	checker, checks := session.(Checker)
	if !checks {
		return true
	}

	ctx, cancel := context.WithTimeout(ctx, aliveTimeout)
	defer cancel()

	return checker.Alive(ctx)
}

// family returns the family resolved earlier for device, if any.
func (s *sessions) family(name string, device *config.Device) (string, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()

	found, known := s.families[name]

	return found.family, known && found.device == device
}

func (s *sessions) remember(name string, device *config.Device, family string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.families[name] = resolved{device: device, family: family}
}

// closeQuietly logs out a session nobody waits for, also when ctx has ended: the device frees the slot
// sooner than at its timeout.
func closeQuietly(ctx context.Context, session Session) {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), closeTimeout)
	defer cancel()

	_ = session.Close(ctx) //nolint:errcheck // Nobody waits for this session; the device expires it.
}
