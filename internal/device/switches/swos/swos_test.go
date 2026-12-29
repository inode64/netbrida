package swos_test

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/device/switches"
	"github.com/inode64/netbrida/internal/device/switches/switchtest"
	"github.com/inode64/netbrida/internal/device/switches/swos"
)

const (
	testSerial   = "serial1"
	model        = "CSS106-1G-4P-1S"
	name         = "swos-css106-2.20.bin"
	old          = "2.19"
	latest       = "2.20"
	binaryImage  = "demo firmware"
	configBackup = "host.b:[],link.b:{en:0x3f},sys.b:{id:'737731'}"
)

type fake struct {
	t                              *testing.T
	current, after, backup, serial string
	posts                          atomic.Int32
	failUpload                     bool
}

func (f *fake) ServeHTTP(out http.ResponseWriter, req *http.Request) {
	if req.Header.Get("Authorization") == "" {
		if req.Method != http.MethodGet {
			f.t.Error("sent a write before authentication")
		}

		out.Header().Set("WWW-Authenticate", `Digest realm="CSS106-1G-4P-1S", qop="auth", nonce="test"`)
		out.WriteHeader(http.StatusUnauthorized)

		return
	}

	if !strings.Contains(req.Header.Get("Authorization"), `uri="`+req.URL.Path+`"`) {
		f.t.Error("wrong Digest target")
	}

	if req.Method == http.MethodPost {
		f.post(out, req)

		return
	}

	var err error

	switch req.URL.Path {
	case "/sys.b":
		version, serial := f.current, testSerial
		if f.posts.Load() == 3 {
			version, serial = f.after, f.serial
		}

		_, err = fmt.Fprintf(out, `{upt:0x1770,sid:'%x',brd:'%x',id:'737731',ver:'%x'}`, serial, model, version)
	case "/backup.swb":
		_, err = io.WriteString(out, f.backup)
	default:
		f.t.Errorf("unexpected GET %s", req.URL.Path)
	}

	if err != nil {
		f.t.Error(err)
	}
}

func (f *fake) post(out http.ResponseWriter, req *http.Request) {
	step := f.posts.Add(1)
	if step > 3 || req.URL.Path != []string{"/pboot", "/upgrade", "/reboot"}[step-1] {
		f.t.Errorf("step %d: %s", step, req.URL.Path)

		return
	}

	if step != 2 {
		body, err := io.ReadAll(req.Body)
		if err != nil || string(body) != "*" || req.Header.Get("Content-Type") != "text/plain" {
			f.t.Error("invalid control request")
		}

		return
	}

	file, header, err := req.FormFile("blob")
	if err != nil {
		f.t.Error(err)

		return
	}

	data, err := io.ReadAll(file)
	if err != nil || header.Filename != name || string(data) != binaryImage {
		f.t.Error("wrong firmware")
	}

	err = file.Close()
	if err != nil {
		f.t.Error(err)
	}

	if f.failUpload {
		out.Header().Set("Content-Length", "5")
		out.WriteHeader(http.StatusOK)
	}
}

func imageFiles(t *testing.T, dir, content string) {
	t.Helper()

	digest := fmt.Sprintf("%x  %s\n", sha256.Sum256([]byte(binaryImage)), name)
	for file, value := range map[string]string{name: content, name + ".sha256": digest} {
		err := os.WriteFile(filepath.Join(dir, file), []byte(value), 0o600)
		if err != nil {
			t.Fatal(err)
		}
	}
}

func (f *fake) run(t *testing.T, hardware, content string) (string, error) {
	t.Helper()
	srv := httptest.NewTestServer(t, f)
	srv.Start()

	dir := t.TempDir()
	imageFiles(t, dir, content)

	args := action.NewArgs()
	args.Set(switches.ParamImage, name)
	args.Set(switches.ParamVersion, latest)
	args.Set("hardware", hardware)
	req, out := switchtest.Request(t, switches.SwOS, srv.Listener.Addr().String(), dir, args)
	err := switchtest.Run(t, swos.Specs(), req, "firmware")

	if f.posts.Load() > 0 {
		paths, globErr := filepath.Glob(filepath.Join(dir, "*.swb"))
		if globErr != nil || len(paths) != 1 {
			t.Fatal("missing backup")
		}

		data, readErr := os.ReadFile(paths[0])
		if readErr != nil || string(data) != configBackup {
			t.Fatal("bad backup")
		}
	}

	return out.String(), err
}

func newFake(t *testing.T) *fake {
	t.Helper()

	return &fake{
		t:          t,
		current:    old,
		after:      latest,
		serial:     testSerial,
		backup:     configBackup,
		posts:      atomic.Int32{},
		failUpload: false,
	}
}

func TestUpgradeVerifiesTheBoardAfterReboot(t *testing.T) {
	t.Parallel()

	for _, serial := range []string{testSerial, "serial2"} {
		device := newFake(t)
		device.serial = serial

		got, err := device.run(t, model, binaryImage)
		if device.posts.Load() != 3 || serial == testSerial && (err != nil || !strings.Contains(got, "verified")) ||
			serial == "serial2" && !errors.Is(err, switches.ErrMismatch) {
			t.Errorf("%s: %q, %v", serial, got, err)
		}
	}
}

func TestRefuseBeforePrimaryBoot(t *testing.T) {
	t.Parallel()

	for _, problem := range []string{"checksum", "model", "version", "backup"} {
		device := newFake(t)
		board, data := model, binaryImage

		switch problem {
		case "checksum":
			data += "!"
		case "model":
			board = "CSS106-5G-1S"
		case "version":
			device.current = latest
		case "backup":
			device.backup = "link.b:{en:0x3f},sys.b:{"
		}

		got, err := device.run(t, board, data)
		if err == nil || device.posts.Load() != 0 || strings.Contains(got, "verified") {
			t.Errorf("%s: %q, %v", problem, got, err)
		}
	}
}

func TestPartialUploadDoesNotRebootOrRepeat(t *testing.T) {
	t.Parallel()
	device := newFake(t)
	device.failUpload = true

	got, err := device.run(t, model, binaryImage)
	if err == nil || device.posts.Load() != 2 || strings.Contains(got, "verified") {
		t.Errorf("%q, %v", got, err)
	}
}
