package uniform_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/secret"
)

func request(t *testing.T, args map[string]any) (*action.Request, *bytes.Buffer) {
	t.Helper()

	cfg := new(config.Config)
	cfg.Global.Backups = t.TempDir()

	values := action.NewArgs()
	for name, value := range args {
		values.Set(name, value)
	}

	var out bytes.Buffer

	return action.NewRequest(cfg, "edge", nil, values, secret.NewMasker(&out)), &out
}

func TestStateAcceptsOnlyTheThreeStates(t *testing.T) {
	t.Parallel()

	for given, want := range map[string]string{
		"": uniform.StateShow, "show": uniform.StateShow, "enable": uniform.StateEnable, "disable": uniform.StateDisable,
	} {
		req, _ := request(t, map[string]any{uniform.ParamState: given})

		got, err := uniform.State(req)
		if err != nil || got != want {
			t.Errorf("State(%q) = %q, %v; want %q", given, got, err, want)
		}
	}

	req, _ := request(t, map[string]any{uniform.ParamState: "on"})

	_, err := uniform.State(req)
	if !errors.Is(err, action.ErrArguments) {
		t.Fatalf("State(on) error = %v; want ErrArguments", err)
	}
}

func TestBackupThenRestoreReadsTheSameFile(t *testing.T) {
	t.Parallel()

	req, _ := request(t, nil)

	path, err := uniform.SaveBackup(req, ".cfg", []byte("hostname edge\n"))
	if err != nil {
		t.Fatal(err)
	}

	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0o600 || filepath.Dir(path) != req.Backups() ||
		!strings.HasPrefix(filepath.Base(path), "edge-") {
		t.Fatalf("backup %s: %v, %v", path, info, err)
	}

	req.Args.Set(uniform.ParamFile, filepath.Base(path))

	data, err := uniform.ReadRestore(req)
	if err != nil || string(data) != "hostname edge\n" {
		t.Fatalf("ReadRestore = %q, %v", data, err)
	}

	for _, bad := range []string{"/etc/hostname", "../x", ""} {
		req.Args.Set(uniform.ParamFile, bad)

		_, err = uniform.ReadRestore(req)
		if !errors.Is(err, action.ErrArguments) {
			t.Errorf("ReadRestore(%q) error = %v; want ErrArguments", bad, err)
		}
	}

	err = os.WriteFile(filepath.Join(req.Backups(), "empty.cfg"), nil, 0o600)
	if err != nil {
		t.Fatal(err)
	}

	req.Args.Set(uniform.ParamFile, "empty.cfg")

	_, err = uniform.ReadRestore(req)
	if !errors.Is(err, action.ErrArguments) {
		t.Fatalf("ReadRestore of an empty file error = %v; want ErrArguments", err)
	}
}

// An empty download is no configuration: saving it would report a backup that restore then refuses.
func TestSaveBackupRefusesAnEmptyConfiguration(t *testing.T) {
	t.Parallel()

	req, _ := request(t, nil)

	path, err := uniform.SaveBackup(req, ".cfg", nil)
	if !errors.Is(err, uniform.ErrEmptyBackup) || path != "" {
		t.Fatalf("SaveBackup(nil) = %q, %v; want ErrEmptyBackup", path, err)
	}

	entries, err := os.ReadDir(req.Backups())
	if err != nil || len(entries) != 0 {
		t.Fatalf("backups directory holds %v, %v; want nothing", entries, err)
	}
}

func TestPrintJSONMasksDataWithoutChangingTheReport(t *testing.T) {
	t.Parallel()

	type report struct {
		Names     map[string]string `json:"names"`
		Detail    string            `json:"detail"`
		PortsDown int               `json:"ports_down"`
		Down      bool              `json:"down"`
	}

	req, out := request(t, nil)
	req.Masker.Add("down", "<COMMUNITY>")
	req.Masker.Add("true", "<TOKEN>")
	req.Masker.Add("123", "<PIN>")
	req.Masker.Add("a\"b&c", "<PASSWORD>")

	data := report{
		Down: true, PortsDown: 123, Detail: "true 123 a\"b&c",
		Names: map[string]string{"switch-down": "down", "extra": "a%22b%26c"},
	}

	err := uniform.PrintJSON(req, data)
	if err != nil {
		t.Fatal(err)
	}

	var got report

	err = json.Unmarshal(out.Bytes(), &got)
	if err != nil || !got.Down || got.PortsDown != data.PortsDown ||
		got.Detail != "<TOKEN> <PIN> <PASSWORD>" || got.Names["switch-<COMMUNITY>"] != "<COMMUNITY>" ||
		got.Names["extra"] != "<PASSWORD>" || len(got.Names) != 2 {
		t.Fatalf("masked report = %s, error %v", out, err)
	}
}

func TestPrintersAlignAndSkipEmptyFields(t *testing.T) {
	t.Parallel()

	req, out := request(t, nil)

	err := uniform.PrintPorts(req, []uniform.Port{
		{Connection: "", Name: "1/0/1", Status: uniform.StatusUp, Speed: "1000M", Description: "Uplink"},
		{Connection: "", Name: "1/0/10", Status: uniform.StatusDisabled, Speed: "", Description: ""},
	})
	if err != nil {
		t.Fatal(err)
	}

	uniform.PrintSystem(req, uniform.System{Name: "edge", Model: "", Serial: "", Firmware: "1.0", Uptime: "3 days"})

	err = req.Masker.Flush()
	if err != nil {
		t.Fatal(err)
	}

	want := "PORT    STATUS    SPEED  DESCRIPTION\n" +
		"1/0/1   up        1000M  Uplink\n" +
		"1/0/10  disabled\n" +
		"name: edge\nfirmware: 1.0\nuptime: 3 days\n"
	if out.String() != want {
		t.Fatalf("output:\n%q\nwant:\n%q", out.String(), want)
	}
}

func TestReadPortsReadsBackTheTablesOfPorts(t *testing.T) {
	t.Parallel()

	port := func(name, status string) uniform.Port {
		return uniform.Port{Name: name, Status: status, Speed: "", Description: "", Connection: ""}
	}

	for output, want := range map[string][]uniform.Port{
		"PORT    STATUS    SPEED  DESCRIPTION\n" +
			"1/0/1   up        1000M  Uplink\n" +
			"1/0/10  disabled\n" +
			"name: edge\n": {port("1/0/1", uniform.StatusUp), port("1/0/10", uniform.StatusDisabled)},
		// A switch adds columns and notes, and a port without speed leaves its cell empty.
		"PORT     STATUS    SPEED        CONNECTION  CRC  DESCRIPTION\n" +
			"Gi1/0/1  up        1000 Mbit/s  copper      0    PORT  STATUS\n" +
			"Gi1/0/2  down                   fiber       -    -\n" +
			"Counters are cumulative since reset; - means unavailable.\n" +
			"sw1: 1 ports could not be matched\n": {port("Gi1/0/1", uniform.StatusUp), port("Gi1/0/2", uniform.StatusDown)},
		"sw1: no port\n": nil,
		"":               nil,
	} {
		if got := uniform.ReadPorts(output); !slices.Equal(got, want) {
			t.Errorf("ReadPorts(%q) = %+v; want %+v", output, got, want)
		}
	}
}

func TestDuration(t *testing.T) {
	t.Parallel()

	for seconds, want := range map[int64]string{
		3723: "01:02:03", 90061: "1 day, 01:01:01", 3*86400 + 4*3600 + 5*60 + 6: "3 days, 04:05:06",
	} {
		if got := uniform.Duration(seconds); got != want {
			t.Errorf("Duration(%d) = %q, want %q", seconds, got, want)
		}
	}
}
