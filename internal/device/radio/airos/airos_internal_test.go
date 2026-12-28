package airos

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

func TestConfigScriptSetsNameAndSyslog(t *testing.T) {
	t.Parallel()

	script, err := configScript("radio-1", "192.0.2.5")
	if err != nil {
		t.Fatal(err)
	}

	for _, want := range []string{
		"f=/tmp/system.cfg\ncp $f $f.antes || exit 1\n",
		"sed -i 's/^resolv.host.1.name=.*/resolv.host.1.name=radio-1/' $f\n",
		"else echo 'resolv.host.1.name=radio-1' >> $f; fi\n",
		"syslog.remote.status=enabled",
		"sed -i 's/^syslog.remote.ip=.*/syslog.remote.ip=192.0.2.5/' $f\n",
		"cfgmtd -w -p /etc/",
		"( sleep 2; /usr/etc/rc.d/rc.softrestart save >/dev/null 2>&1 ) &\n",
	} {
		if !strings.Contains(script, want) {
			t.Errorf("script lacks %q:\n%s", want, script)
		}
	}

	script, err = configScript("", "192.0.2.5")
	if err != nil || strings.Contains(script, "resolv.host") {
		t.Fatalf("script without a name = %q, %v", script, err)
	}

	_, err = configScript("", "192.0.2.5/24")
	if !errors.Is(err, action.ErrArguments) {
		t.Fatalf("configScript(bad server) error = %v; want ErrArguments", err)
	}
}

func TestConfigureRefusesUnsafeNames(t *testing.T) {
	t.Parallel()

	cfg, err := config.Parse([]byte("global:\n  user: ubnt\n  password: Secret123\n  server: 192.0.2.5\n" +
		"devices:\n  radio1:\n    address: 192.0.2.40\n    type: radio\n"))
	if err != nil {
		t.Fatal(err)
	}

	for _, name := range []string{"a'b", "a/b", "a b", "-a", strings.Repeat("a", 64), "a\nb"} {
		values := action.NewArgs()
		values.Set("name", name)

		req := action.NewRequest(cfg, "radio1", cfg.Devices["radio1"], values, secret.NewMasker(io.Discard))

		err = configure(t.Context(), req)
		if !errors.Is(err, action.ErrArguments) {
			t.Errorf("configure(%q) error = %v; want ErrArguments", name, err)
		}
	}
}

func TestConfigureEnablesRemoteSyslogWithoutItsLine(t *testing.T) {
	t.Parallel()

	fake := newFakeRadio(t)

	script, err := configScript("", "192.0.2.5")
	if err != nil {
		t.Fatal(err)
	}

	output, err := fake.shell(t.Context(), script)
	if err != nil {
		t.Fatal(err)
	}

	if saved := fake.read("flash.cfg"); !strings.Contains(saved, "syslog.remote.ip=192.0.2.5\n") ||
		!strings.Contains(saved, "syslog.remote.status=enabled\n") {
		t.Fatalf("saved without remote syslog enabled:\n%s\noutput:\n%s", saved, output)
	}
}

// The next change would save to the flash what this one could not, without showing it.
func TestConfigureThatCannotSaveKeepsNothing(t *testing.T) {
	t.Parallel()

	fake := newFakeRadio(t)
	before := fake.read(stateFile)

	// A directory in the place of the file makes cfgmtd fail.
	err := os.MkdirAll(filepath.Join(fake.path("flash.cfg"), stateFile), 0o700)
	if err != nil {
		t.Fatal(err)
	}

	script, err := configScript("renamed", "192.0.2.5")
	if err != nil {
		t.Fatal(err)
	}

	output, err := fake.shell(t.Context(), script)
	if err == nil || fake.read(stateFile) != before {
		t.Fatalf("configure = %v; the running configuration is now\n%s\n%s", err, fake.read(stateFile), output)
	}
}
