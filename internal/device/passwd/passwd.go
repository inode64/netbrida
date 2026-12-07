// Package passwd changes the password of a device in steps that survive an interruption: the new password
// lives in a file shared by every device that gets it, the change is noted in <file>.pending while in
// progress, checked by logging in again and recorded in the configuration before the device saves it.
package passwd

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"time"
	"unicode"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/filelock"
	"github.com/inode64/netbrida/internal/sleep"
)

const (
	// ParamFile names the parameter with the new password file.
	ParamFile = "new_password_file"

	passwordLength = 14
	// generatedAlphabet leaves out characters that are easy to confuse; every device accepts the rest.
	generatedAlphabet = "ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789"
	pendingSuffix     = ".pending"
	retryPause        = 2 * time.Second
)

// Device is how one device logs in as the configured user.
type Device interface {
	// Login opens a session with password.
	Login(ctx context.Context, password string) (Session, error)
	// Refused reports whether a login error means the password was refused, so the new one may be tried;
	// errors such as a blocked account must stop the run.
	Refused(err error) bool
}

// Session is a device logged in to.
type Session interface {
	// Change sets the password of user from current to next.
	Change(ctx context.Context, user, current, next string) error
	// Save keeps the change across a reboot; devices that store it at once do nothing.
	Save(ctx context.Context) error
	// Close logs out.
	Close(ctx context.Context) error
}

// Spec is the password function of a device type.
func Spec(kind config.Kind, families []string, run func(context.Context, *action.Request) error) *action.Spec {
	return &action.Spec{
		Run: run, Kind: kind, Name: "password", Families: families, Change: nil, Level: config.LevelAdmin,
		Summary: "Change the password of the configured user to the one in new_password_file, generated there " +
			"when the file does not exist. The change is noted in <file>.pending, checked by logging in again, " +
			"recorded in the configuration (password_file of the device) and only then saved on the device.",
		Params: []action.Param{{
			Name: ParamFile, Type: action.String, Required: true,
			Description: "Owner-only file with the new password, shared by every device that gets it.",
		}},
	}
}

// Change logs in with the configured password, or with the new one when an earlier run changed it without
// recording it, changes it, checks it and records it before the device saves it: if the new password did
// not work, devices that keep the change unsaved bring back the old one on reboot.
func Change(ctx context.Context, req *action.Request, device Device) error {
	file, err := filepath.Abs(req.Args.String(ParamFile))
	if err != nil {
		return fmt.Errorf("new password file: %w", err)
	}

	next, err := newPassword(req, file)
	if err != nil {
		return err
	}

	current, err := req.Password()
	if err != nil {
		return err
	}

	session, current, err := loginEither(ctx, req, device, current, next)
	if err != nil {
		return err
	}

	err = pending(file, req, true)
	if err != nil {
		_ = session.Close(ctx) //nolint:errcheck // The pending file error is the one to report.

		return err
	}

	if current == next {
		return record(ctx, req, session, file, "already had the new password")
	}

	err = session.Change(ctx, req.User(), current, next)
	logoutErr := session.Close(ctx)

	if err != nil {
		return fmt.Errorf("%s: change refused; the attempt stays in %s%s in case it applied: %w",
			req.Name, file, pendingSuffix, err)
	}

	if logoutErr != nil {
		req.Printf("%s: logout after the change failed: %v", req.Name, logoutErr)
	}

	err = sleep.For(ctx, retryPause)
	if err != nil {
		return err
	}

	session, err = device.Login(ctx, next)
	if err != nil {
		return fmt.Errorf("%s: the new password does not log in; the configuration file and the device "+
			"configuration are untouched and the attempt stays in %s%s: %w", req.Name, file, pendingSuffix, err)
	}

	return record(ctx, req, session, file, "password changed and checked")
}

// Generate returns a random password with upper and lower case letters and digits.
func Generate() (string, error) {
	limit := big.NewInt(int64(len(generatedAlphabet)))

	for {
		password := make([]byte, passwordLength)

		for index := range password {
			pick, err := rand.Int(rand.Reader, limit)
			if err != nil {
				return "", fmt.Errorf("generate password: %w", err)
			}

			password[index] = generatedAlphabet[pick.Int64()]
		}

		text := string(password)
		if strings.IndexFunc(text, unicode.IsUpper) >= 0 && strings.IndexFunc(text, unicode.IsLower) >= 0 &&
			strings.IndexFunc(text, unicode.IsDigit) >= 0 {
			return text, nil
		}
	}
}

//nolint:ireturn // The session of whatever device type logs in.
func loginEither(ctx context.Context, req *action.Request, device Device, current, next string) (
	Session, string, error,
) {
	session, err := device.Login(ctx, current)
	if err == nil || !device.Refused(err) || current == next {
		return session, current, err
	}

	req.Printf("%s: the configured password is refused; trying the new one", req.Name)

	// A pause keeps devices that count failures from locking the account.
	err = sleep.For(ctx, retryPause)
	if err != nil {
		return nil, "", err
	}

	session, err = device.Login(ctx, next)
	if err != nil {
		return nil, "", fmt.Errorf("neither the configured nor the new password works: %w", err)
	}

	return session, next, nil
}

// record writes the new password file into the configuration, then saves the device and logs out.
func record(ctx context.Context, req *action.Request, session Session, file, outcome string) error {
	err := config.SetDevicePasswordFile(req.Config.Path, req.Name, file)
	if err != nil {
		_ = session.Close(ctx) //nolint:errcheck // The recording error is the one to report.

		return fmt.Errorf("%s: %s, but recording it failed: %w", req.Name, outcome, err)
	}

	saveErr := session.Save(ctx)
	logoutErr := session.Close(ctx)

	if saveErr != nil {
		return fmt.Errorf("%s: %s and recorded, but the device configuration was not saved "+
			"(a reboot may bring back the old password): %w", req.Name, outcome, saveErr)
	}

	if logoutErr != nil {
		req.Printf("%s: logout failed: %v", req.Name, logoutErr)
	}

	// Recording the credential locally does not make an unsaved device survive a reboot.
	err = pending(file, req, false)
	if err != nil {
		return fmt.Errorf("%s: %s, recorded and saved, but clearing the pending note failed: %w",
			req.Name, outcome, err)
	}

	req.Printf("%s (%s): %s, recorded and saved on the device", req.Name, req.Family, outcome)

	return nil
}

// newPassword reads the shared new password, generating it into file the first time.
func newPassword(req *action.Request, file string) (string, error) {
	data, err := os.ReadFile(file) //nolint:gosec // The operator names the file.

	switch {
	case errors.Is(err, os.ErrNotExist):
		data, err = generate(req, file)
		if err != nil {
			return "", err
		}
	case err != nil:
		return "", fmt.Errorf("read %s: %w", file, err)
	}

	info, err := os.Stat(file)
	if err != nil || info.Mode().Perm()&0o077 != 0 {
		return "", fmt.Errorf("%w: %s must exist with mode 0600 or 0400", config.ErrInvalid, file)
	}

	next := strings.TrimRight(string(data), "\r\n")
	if next == "" {
		return "", fmt.Errorf("%w: %s is empty", config.ErrInvalid, file)
	}

	req.Masker.Add(next, "<NEW-PASSWORD>")

	return next, nil
}

// generate writes a new password into file and returns the content of file. Another run on a device that
// shares it may create it at the same time: the password is written whole into a file of its own and linked
// as file only if file is still not there, else the other run's is taken, so every device gets the same.
func generate(req *action.Request, file string) ([]byte, error) {
	generated, err := Generate()
	if err != nil {
		return nil, err
	}

	temp, err := os.CreateTemp(filepath.Dir(file), "."+filepath.Base(file)+".*")
	if err != nil {
		return nil, fmt.Errorf("create a file next to %s: %w", file, err)
	}

	_, err = temp.WriteString(generated + "\n")

	closeErr := temp.Close()
	if err == nil {
		err = closeErr
	}

	if err == nil {
		err = os.Link(temp.Name(), file)
	}

	_ = os.Remove(temp.Name()) //nolint:errcheck // Only its link as file, if any, is needed.

	switch {
	case errors.Is(err, os.ErrExist):
		data, readErr := os.ReadFile(file) //nolint:gosec // The operator names the file.
		if readErr != nil {
			return nil, fmt.Errorf("read %s: %w", file, readErr)
		}

		return data, nil
	case err != nil:
		return nil, fmt.Errorf("write %s: %w", file, err)
	}

	req.Printf("new password generated in %s", file)

	return []byte(generated), nil
}

// pending notes (add) or clears (!add) a change in progress for the device in <file>.pending, so an
// interrupted run shows which devices may already have the new password.
func pending(file string, req *action.Request, add bool) error {
	path := file + pendingSuffix

	// Runs on devices that share the file note their changes at the same time; each rewrites the whole file.
	unlock, err := filelock.Dir(path)
	if err != nil {
		return err
	}

	defer unlock()

	data, err := os.ReadFile(path) //nolint:gosec // Next to the operator's file.
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("read %s: %w", path, err)
	}

	var kept []string

	for line := range strings.Lines(string(data)) {
		fields := strings.Fields(line)
		if len(fields) >= 3 && fields[2] != req.Name {
			kept = append(kept, strings.TrimRight(line, "\n"))
		}
	}

	if add {
		kept = append(kept, fmt.Sprintf("%s %s %s %s", time.Now().Format(time.DateTime), req.Name,
			req.Address(), req.User()))
	}

	if len(kept) == 0 {
		err = os.Remove(path)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove %s: %w", path, err)
		}

		return nil
	}

	err = os.WriteFile(path, []byte(strings.Join(kept, "\n")+"\n"), 0o600)
	if err != nil {
		return fmt.Errorf("write %s: %w", path, err)
	}

	return nil
}
