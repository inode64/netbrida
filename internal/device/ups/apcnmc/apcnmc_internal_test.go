package apcnmc

import (
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/secret"
)

func request(t *testing.T, args map[string]any) *action.Request {
	t.Helper()

	cfg, err := config.Parse([]byte("global:\n  user: apc\n  password: Secret123\n  backups: " + t.TempDir() +
		"\ndevices:\n  ups1:\n    address: 192.0.2.10\n    type: ups\n"))
	if err != nil {
		t.Fatal(err)
	}

	values := action.NewArgs()
	for name, value := range args {
		values.Set(name, value)
	}

	return action.NewRequest(cfg, "ups1", cfg.Devices["ups1"], values, secret.NewMasker(io.Discard))
}

func TestStepsOrderModulesAndReadVersions(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	for _, name := range []string{
		"apc_hw05_sumx_708.bin", "apc_hw05_aos_708.bin", "apc_hw05_bootmon_108.bin", "apc_hw05_bootmon_109.bin",
		"apc_hw05_aos_709.bin", "apc_hw05_sumx_709.bin", "README.txt",
	} {
		err := os.WriteFile(filepath.Join(dir, name), []byte("image"), 0o600)
		if err != nil {
			t.Fatal(err)
		}
	}

	got, err := steps(dir)
	if err != nil {
		t.Fatal(err)
	}

	want := []step{
		{file: filepath.Join(dir, "apc_hw05_bootmon_109.bin"), field: "Bootmon", version: "bootmon:v1.0.9"},
		{file: filepath.Join(dir, "apc_hw05_aos_709.bin"), field: "AOS", version: "aos:v7.0.9"},
		{file: filepath.Join(dir, "apc_hw05_sumx_709.bin"), field: "App", version: "sumx:v7.0.9"},
	}

	for index := range want {
		if got[index] != want[index] {
			t.Fatalf("steps()[%d] = %+v; want %+v", index, got[index], want[index])
		}
	}

	err = os.Remove(want[1].file)
	if err == nil {
		err = os.Remove(filepath.Join(dir, "apc_hw05_aos_708.bin"))
	}

	if err != nil {
		t.Fatal(err)
	}

	_, err = steps(dir)
	if !errors.Is(err, action.ErrArguments) {
		t.Fatalf("steps() without AOS error = %v; want ErrArguments", err)
	}
}

// The last image by name would be installed: of an application or a generation the card may not take.
func TestStepsRefuseTheImagesOfTwoCards(t *testing.T) {
	t.Parallel()

	for name, others := range map[string][]string{
		"applications": {"apc_hw05_sy_704.bin"},
		"generations":  {"apc_hw02_aos_721.bin", "apc_hw02_bootmon_109.bin", "apc_hw02_sumx_721.bin"},
	} {
		dir := t.TempDir()
		for _, file := range append(others, "apc_hw05_aos_708.bin", "apc_hw05_bootmon_108.bin", "apc_hw05_sumx_708.bin") {
			writePrivate(t, filepath.Join(dir, file), "image")
		}

		got, err := steps(dir)
		if !errors.Is(err, action.ErrArguments) {
			t.Errorf("steps() of two %s = %v, %v; want ErrArguments", name, got, err)
		}
	}
}

func TestModuleVersionsFromTheSystemPage(t *testing.T) {
	t.Parallel()

	page := "apc>system\nName:      ups1\nBootmon:   bootmon:v1.0.9\nAOS:       aos:v7.0.9\n" +
		"App:       sumx:v7.0.9\napc>exit\n"

	found := map[string]string{}
	for _, match := range moduleVersion.FindAllStringSubmatch(page, -1) {
		found[match[1]] = match[2]
	}

	if describe(found) != "Bootmon bootmon:v1.0.9, AOS aos:v7.0.9, App sumx:v7.0.9" {
		t.Fatalf("versions = %v", found)
	}
}

func TestFileFunctionsValidateArguments(t *testing.T) {
	t.Parallel()

	for name, args := range map[string]map[string]any{
		"download via":  {"remote": "config.ini", paramVia: "http"},
		"download name": {"remote": "config.ini\nDELE event.txt"},
		"upload via":    {"file": "/dev/null", paramVia: "tftp"},
		"upload empty":  {"file": "/dev/null"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			run := download
			if _, isUpload := args["file"]; isUpload {
				run = upload
			}

			err := run(t.Context(), request(t, args))
			if !errors.Is(err, action.ErrArguments) {
				t.Fatalf("error = %v; want ErrArguments", err)
			}
		})
	}

	_, err := session(t.Context(), request(t, map[string]any{paramVia: "serial"}), nil, defaultPause, consoleTimeout)
	if !errors.Is(err, action.ErrArguments) {
		t.Fatalf("session(via serial) error = %v; want ErrArguments", err)
	}
}

// The run ends before it connects: what matters is what its output hides from then on.
func TestConsoleHidesTheCommunity(t *testing.T) {
	t.Parallel()

	const community = "fixture-ro"

	req := request(t, map[string]any{paramVia: "rsh"})
	req.Config.Global.SNMP.Community = community

	err := consoleRun(t.Context(), req)
	if !errors.Is(err, action.ErrArguments) {
		t.Fatalf("console via rsh = %v; want ErrArguments", err)
	}

	if text := req.Masker.Mask("Community: " + community); strings.Contains(text, community) {
		t.Fatalf("console shows %q; want the community hidden", text)
	}
}
