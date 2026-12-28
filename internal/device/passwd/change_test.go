package passwd_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/passwd"
	"github.com/inode64/netbrida/internal/secret"
)

var errRefused = errors.New("refused")

const oldPassword = "Old1"

// fake is a device that keeps one password, as a switch does until it is saved.
type fake struct {
	saveErr  error
	password string
	// changing runs when the device is asked for the change.
	changing func()
	logins   []string
	saves    int
	// expired counts the logouts that got a context already ended.
	expired int
	mu      sync.Mutex
}

// newFake is a device with password and nothing else to tell.
func newFake(password string) *fake {
	return &fake{
		saveErr: nil, password: password, changing: nil, logins: nil, saves: 0, expired: 0, mu: sync.Mutex{},
	}
}

//nolint:ireturn // The interface passwd.Change works with.
func (f *fake) Login(_ context.Context, password string) (passwd.Session, error) {
	f.mu.Lock()
	defer f.mu.Unlock()

	f.logins = append(f.logins, password)

	if password != f.password {
		return nil, errRefused
	}

	return &fakeSession{device: f}, nil
}

func (*fake) Refused(err error) bool { return errors.Is(err, errRefused) }

type fakeSession struct{ device *fake }

func (s *fakeSession) Change(_ context.Context, _, current, next string) error {
	s.device.mu.Lock()
	defer s.device.mu.Unlock()

	if s.device.changing != nil {
		s.device.changing()
	}

	if current != s.device.password {
		return errRefused
	}

	s.device.password = next

	return nil
}

func (s *fakeSession) Save(context.Context) error {
	s.device.mu.Lock()
	defer s.device.mu.Unlock()

	s.device.saves++

	return s.device.saveErr
}

func (s *fakeSession) Close(ctx context.Context) error {
	s.device.mu.Lock()
	defer s.device.mu.Unlock()

	if ctx.Err() != nil {
		s.device.expired++
	}

	return nil
}

func setup(t *testing.T, password string) (*action.Request, *bytes.Buffer, string) {
	t.Helper()

	dir := t.TempDir()
	path := filepath.Join(dir, "netbrida.yaml")

	err := os.WriteFile(path, []byte("devices:\n  ups:\n    address: 192.0.2.40\n    type: ups\n"+
		"    family: apc-nmc\n    user: admin\n    password: "+password+"\n"), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}

	device, err := cfg.Device("ups")
	if err != nil {
		t.Fatal(err)
	}

	args := action.NewArgs()
	newFile := filepath.Join(dir, "new.pass")
	args.Set(passwd.ParamFile, newFile)

	var out bytes.Buffer

	req := action.NewRequest(cfg, "ups", device, args, secret.NewMasker(&out))
	req.Family = "apc-nmc"

	return req, &out, newFile
}

func TestChangeGeneratesChecksAndRecords(t *testing.T) {
	t.Parallel()

	req, out, newFile := setup(t, oldPassword)
	device := newFake(oldPassword)

	err := passwd.Change(t.Context(), req, device)
	if err != nil {
		t.Fatal(err)
	}

	data, err := os.ReadFile(newFile) //nolint:gosec // A file of the test directory.
	if err != nil {
		t.Fatal(err)
	}

	next := strings.TrimSpace(string(data))
	if device.password != next || device.saves != 1 || len(device.logins) != 2 || device.logins[1] != next {
		t.Fatalf("device password changed %v, saves %d, logins %d", device.password == next, device.saves,
			len(device.logins))
	}

	recorded, err := config.Load(req.Config.Path)
	if err != nil {
		t.Fatal(err)
	}

	entry, err := recorded.Device("ups")
	if err != nil || entry.Credentials.PasswordFile != newFile || entry.Credentials.Password != "" {
		t.Fatalf("recorded device = %+v, %v", entry, err)
	}

	_, err = os.Stat(newFile + ".pending")
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("the pending file stayed: %v", err)
	}

	err = req.Masker.Flush()
	if err != nil {
		t.Fatal(err)
	}

	if strings.Contains(out.String(), next) || !strings.Contains(out.String(), "password changed and checked") {
		t.Fatalf("output %q", out.String())
	}
}

func TestChangeKeepsPendingUntilSaveSucceeds(t *testing.T) {
	t.Parallel()

	for name, password := range map[string]string{"new": oldPassword, "resumed": retryPassword} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			checkSaveRetry(t, password)
		})
	}
}

const retryPassword = "RetryPass2"

func checkSaveRetry(t *testing.T, password string) {
	t.Helper()

	req, _, newFile := setup(t, password)

	err := os.WriteFile(newFile, []byte(retryPassword+"\n"), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	device := newFake(password)
	device.saveErr = errRefused

	err = passwd.Change(t.Context(), req, device)
	if !errors.Is(err, errRefused) {
		t.Fatalf("failed save = %v; want the save error", err)
	}

	data, err := fs.ReadFile(os.DirFS(filepath.Dir(newFile)), filepath.Base(newFile)+".pending")
	if err != nil || !strings.Contains(string(data), " ups ") {
		t.Fatalf("failed save lost its pending note: %q, %v", data, err)
	}

	recorded, err := config.Load(req.Config.Path)
	if err != nil {
		t.Fatal(err)
	}

	req.Config, req.Device = recorded, recorded.Devices[req.Name]
	device.saveErr = nil

	err = passwd.Change(t.Context(), req, device)
	if err != nil || device.saves != 2 {
		t.Fatalf("retry = %v, saves = %d; want two save attempts", err, device.saves)
	}

	_, err = os.Stat(newFile + ".pending")
	if !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("successful retry left its pending note: %v", err)
	}
}

// A device that already has the new password, from a run interrupted before recording it, is only recorded.
func TestChangeRecordsAnEarlierUnrecordedChange(t *testing.T) {
	t.Parallel()

	req, _, newFile := setup(t, oldPassword)

	err := os.WriteFile(newFile, []byte("New2xyz\n"), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	device := newFake("New2xyz")

	err = passwd.Change(t.Context(), req, device)
	if err != nil {
		t.Fatal(err)
	}

	if len(device.logins) != 2 || device.logins[0] != oldPassword || device.saves != 1 {
		t.Fatalf("logins %v, saves %d", device.logins, device.saves)
	}
}

func TestChangeRefusesAnOpenNewPasswordFile(t *testing.T) {
	t.Parallel()

	req, _, newFile := setup(t, oldPassword)

	err := os.WriteFile(newFile, []byte("New2xyz\n"), 0o644) //nolint:gosec // The mode under test.
	if err != nil {
		t.Fatal(err)
	}

	device := newFake(oldPassword)

	err = passwd.Change(t.Context(), req, device)
	if !errors.Is(err, config.ErrInvalid) || len(device.logins) != 0 {
		t.Fatalf("error = %v after %d logins; want ErrInvalid before any login", err, len(device.logins))
	}
}

// Runs on several devices that share a new password file not yet there, as parallel MCP calls, give every
// device the one password the file ends up holding: one that kept a password of its own would be left with
// a password no file holds.
func TestConcurrentChangesShareTheGeneratedPassword(t *testing.T) {
	t.Parallel()

	const devices = 6

	dir := t.TempDir()
	path := filepath.Join(dir, "netbrida.yaml")
	newFile := filepath.Join(dir, "new.pass")
	lines := make([]string, 0, devices+1)
	lines = append(lines, "global:\n  user: admin\n  password: "+oldPassword+"\ndevices:\n")

	for index := range devices {
		lines = append(lines, fmt.Sprintf("  ups%d:\n    address: 192.0.2.%d\n    type: ups\n", index, index+1))
	}

	err := os.WriteFile(path, []byte(strings.Join(lines, "")), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	cfg, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}

	fakes := make([]*fake, devices)

	var group sync.WaitGroup

	for index := range devices {
		fakes[index] = newFake(oldPassword)
		name := fmt.Sprintf("ups%d", index)
		args := action.NewArgs()
		args.Set(passwd.ParamFile, newFile)
		req := action.NewRequest(cfg, name, cfg.Devices[name], args, secret.NewMasker(io.Discard))

		group.Go(func() {
			changeErr := passwd.Change(t.Context(), req, fakes[index])
			if changeErr != nil {
				t.Error(changeErr)
			}
		})
	}

	group.Wait()

	data, err := os.ReadFile(newFile) //nolint:gosec // A file of the test directory.
	if err != nil {
		t.Fatal(err)
	}

	for index, device := range fakes {
		if device.password != strings.TrimSpace(string(data)) {
			t.Errorf("ups%d has a password the file does not hold", index)
		}
	}
}

// With the context of a cancelled run, no logout would leave this host.
func TestChangeLogsOutOfACancelledRun(t *testing.T) {
	t.Parallel()

	req, _, _ := setup(t, oldPassword)
	ctx, cancel := context.WithCancel(t.Context())

	device := newFake(oldPassword)
	device.changing = cancel

	err := passwd.Change(ctx, req, device)
	if !errors.Is(err, context.Canceled) || device.expired != 0 {
		t.Errorf("Change() = %v with %d logouts that never left", err, device.expired)
	}
}

// The device already has the new password when the run is cancelled: the error says so, and the note keeps it.
func TestChangeCancelledAfterTheDeviceTookIt(t *testing.T) {
	t.Parallel()

	req, _, _ := setup(t, oldPassword)
	device := newFake(oldPassword)

	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()

	device.changing = cancel

	err := passwd.Change(ctx, req, device)
	if err == nil || !errors.Is(err, context.Canceled) ||
		!strings.Contains(err.Error(), "with the new password on the device") {
		t.Fatalf("Change() = %v; want that the device has the new password", err)
	}
}
