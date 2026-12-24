package apcnmc

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/backups"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/transport/ftpclient"
	"github.com/inode64/netbrida/internal/transport/sshclient"
)

const (
	// paramDir names a directory, of the card or of this host, and paramRemote a file on the card.
	paramDir     = "dir"
	paramRemote  = "remote"
	viaFTP       = "ftp"
	viaSCP       = "scp"
	copyTimeout  = 120 * time.Second
	uploadTimout = 15 * time.Minute
)

var (
	errUnexpected = errors.New("unexpected answer from the card")
	// errLogout is a failure to log out of FTP after the card confirmed a copy.
	errLogout = errors.New("closing FTP")
)

func viaFiles() action.Param {
	return action.Param{
		Name: paramVia, Type: action.String, Required: false,
		Description: "ftp (default) or scp; NMC3 cards may only offer scp.",
	}
}

func filesSpec() *action.Spec {
	return &action.Spec{
		Run: listFiles, Kind: config.KindUPS, Name: "files", Families: families(), Change: nil, Level: config.LevelRead,
		Summary: "List the files of the card by FTP, such as config.ini, event.txt and data.txt.",
		Params: []action.Param{
			{
				Name:        paramDir,
				Description: "Directory on the card (default the root).",
				Type:        action.String,
				Required:    false,
			},
		},
	}
}

func downloadSpec() *action.Spec {
	return &action.Spec{
		Run:      download,
		Kind:     config.KindUPS,
		Name:     "download",
		Families: families(),
		Change:   nil,
		Level:    config.LevelBackup,
		Summary: "Download a file of the card, such as config.ini or event.txt, into the backups directory " +
			"with owner-only permissions.",
		Params: []action.Param{
			{Name: paramRemote, Description: "File on the card.", Type: action.String, Required: true},
			viaFiles(),
		},
	}
}

func uploadSpec() *action.Spec {
	return &action.Spec{
		Run: upload, Kind: config.KindUPS, Name: "upload", Families: families(), Change: nil, Level: config.LevelAdmin,
		Summary: "Upload a file of this host to the card in binary. A configuration file applies its settings " +
			"and a firmware image reboots the card to install it; firmware upgrades NMC2 modules in order.",
		Params: []action.Param{
			{Name: "file", Description: "File on this host.", Type: action.String, Required: true},
			{
				Name: paramRemote, Description: "Name on the card (default the name of file).",
				Type: action.String, Required: false,
			},
			viaFiles(),
		},
	}
}

func listFiles(ctx context.Context, req *action.Request) error {
	client, err := dialFTP(ctx, req)
	if err != nil {
		return err
	}

	names, err := client.List(req.Args.String(paramDir))
	closeErr := client.Close()

	if err != nil {
		return err
	}

	for _, name := range names {
		req.Printf("%s", name)
	}

	return closeErr
}

func dialFTP(ctx context.Context, req *action.Request) (*ftpclient.Client, error) {
	password, err := req.Password()
	if err != nil {
		return nil, err
	}

	return ftpclient.Dial(ctx, req.Address(), req.User(), password)
}

// remoteName checks a path on the card: commands carry it on one line.
func remoteName(name string) (string, error) {
	if strings.TrimSpace(name) == "" || strings.ContainsAny(name, "\r\n\x00") {
		return "", fmt.Errorf("%w: %q is not a file name on the card", action.ErrArguments, name)
	}

	return name, nil
}

func download(ctx context.Context, req *action.Request) error {
	remote, err := remoteName(req.Args.String(paramRemote))
	if err != nil {
		return err
	}

	via := req.Args.String(paramVia)
	if via != "" && via != viaFTP && via != viaSCP {
		return fmt.Errorf("%w: via must be ftp or scp, not %q", action.ErrArguments, via)
	}

	target, file, err := createBackup(req, path.Base(remote))
	if err != nil {
		return err
	}

	ctx, cancel := context.WithTimeout(ctx, copyTimeout)
	defer cancel()

	size, err := fetch(ctx, req, via, remote, file)

	closeErr := file.Close()
	if err == nil {
		err = closeErr
	}

	if err == nil && size == 0 {
		err = fmt.Errorf("%w: %s is empty", errUnexpected, remote)
	}

	if err != nil {
		_ = os.Remove(target) //nolint:errcheck // The copy failed; the error says why.

		return err
	}

	req.Printf("%s: %s -> %s (%d bytes)", req.Name, remote, target, size)

	return nil
}

// fetch copies remote into out. Over SCP, an NMC3 ends every copy with a failure status after the data;
// sshclient.Get ignores that status and the size decides.
func fetch(ctx context.Context, req *action.Request, via, remote string, out io.Writer) (int64, error) {
	if via == viaSCP {
		client, err := dialSSH(ctx, req)
		if err != nil {
			return 0, err
		}

		size, err := client.Get(remote, out)
		closeErr := client.Close()

		if err == nil {
			err = closeErr
		}

		return size, err
	}

	client, err := dialFTP(ctx, req)
	if err != nil {
		return 0, err
	}

	size, err := client.Retrieve(remote, out)
	closeErr := client.Close()

	if err == nil {
		err = closeErr
	}

	return size, err
}

// dialSSH connects for an SCP copy. The copy takes no context, so the connection closes when ctx ends; the
// callers cancel ctx on return, and closing twice is harmless.
func dialSSH(ctx context.Context, req *action.Request) (*sshclient.Client, error) {
	password, err := req.Password()
	if err != nil {
		return nil, err
	}

	client, err := sshclient.Dial(ctx, req.Address(), uniform.SSHOptions(req, req.User(), password))
	if err != nil {
		return nil, err
	}

	context.AfterFunc(ctx, func() { _ = client.Close() }) //nolint:errcheck // The copy reports the failure.

	return client, nil
}

// createBackup creates an owner-only file for a copy of name in the backups directory.
func createBackup(req *action.Request, name string) (string, *os.File, error) {
	dir := req.Backups()

	err := os.MkdirAll(dir, 0o700)
	if err != nil {
		return "", nil, fmt.Errorf("backups directory: %w", err)
	}

	target := filepath.Join(dir, req.Name+"-"+time.Now().Format(backups.StampLayout)+"-"+filepath.Base(name))

	file, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600) //nolint:gosec // Built above.
	if err != nil {
		return "", nil, fmt.Errorf("create backup: %w", err)
	}

	return target, file, nil
}

func upload(ctx context.Context, req *action.Request) error {
	local := req.Args.String("file")

	remote := req.Args.String(paramRemote)
	if remote == "" {
		remote = filepath.Base(local)
	}

	remote, err := remoteName(remote)
	if err != nil {
		return err
	}

	via := req.Args.String(paramVia)
	if via != "" && via != viaFTP && via != viaSCP {
		return fmt.Errorf("%w: via must be ftp or scp, not %q", action.ErrArguments, via)
	}

	ctx, cancel := context.WithTimeout(ctx, uploadTimout)
	defer cancel()

	err = putFile(ctx, req, via, local, remote)
	if err != nil {
		return err
	}

	req.Printf("%s: %s -> %s", req.Name, local, remote)

	return nil
}

func openLocal(local string) (*os.File, int64, error) {
	file, err := os.Open(local) //nolint:gosec // The operator names the file to upload.
	if err != nil {
		return nil, 0, fmt.Errorf("upload: %w", err)
	}

	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() == 0 {
		_ = file.Close() //nolint:errcheck // Read-only.

		return nil, 0, fmt.Errorf("%w: %s is not a non-empty regular file", action.ErrArguments, local)
	}

	return file, info.Size(), nil
}

// putFile stores local as remote over via. The card may reboot to install a firmware right after confirming
// it, so a failure to log out afterwards is only reported.
func putFile(ctx context.Context, req *action.Request, via, local, remote string) error {
	file, size, err := openLocal(local)
	if err != nil {
		return err
	}

	defer file.Close() //nolint:errcheck // Read-only.

	err = send(ctx, req, via, remote, file, size)
	if errors.Is(err, errLogout) {
		req.Printf("%s: %v", req.Name, err)

		return nil
	}

	return err
}

// send stores source, of size bytes, as remote over via.
func send(ctx context.Context, req *action.Request, via, remote string, source io.Reader, size int64) error {
	if via == viaSCP {
		client, err := dialSSH(ctx, req)
		if err != nil {
			return err
		}

		err = client.Put(remote, source, size)
		closeErr := client.Close()

		if err != nil {
			return fmt.Errorf("%w (an NMC3 ends every SCP copy with a failure status: check the event log of "+
				"the card)", err)
		}

		return closeErr
	}

	client, err := dialFTP(ctx, req)
	if err != nil {
		return err
	}

	err = client.Store(remote, source)
	closeErr := client.Close()

	if err != nil {
		return err
	}

	if closeErr != nil {
		return fmt.Errorf("%w: %w", errLogout, closeErr)
	}

	return nil
}
