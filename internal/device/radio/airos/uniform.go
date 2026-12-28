package airos

import (
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/passwd"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/sleep"
)

const (
	systemCfg = "/tmp/system.cfg"
	fileLine  = "f=" + systemCfg + "\n"
	// copyLine keeps the running configuration aside, in /tmp/system.cfg.antes until the radio reboots.
	copyLine = "cp $f $f.antes || exit 1\n"
	saveLine = saveOr + saveFailed
	// saveOr saves to the flash, or runs what comes next up to saveFailed.
	saveOr     = `cfgmtd -w -p /etc/ >/dev/null 2>&1 && echo "saved to flash" || { `
	saveFailed = `echo "cfgmtd failed"; exit 1; }` + "\n"
	// saveOrRestore saves to the flash or puts the running configuration copyLine kept back.
	saveOrRestore = saveOr + "cat $f.antes > $f; " + saveFailed
	// applyLine applies the configuration as the Apply button of the web does, in the background because
	// rc.softrestart restarts the services the SSH session runs under.
	applyLine = "( sleep 2; /usr/etc/rc.d/rc.softrestart save >/dev/null 2>&1 ) &\necho applying\n"
	// rebootLine reboots in the background so that the command ends and the SSH session closes cleanly.
	rebootLine = "( sleep 2; reboot ) >/dev/null 2>&1 &\necho rebooting\n"
	// cfgEnd ends the here-document of a restored system.cfg; checkCfg makes sure no line of the file is it.
	cfgEnd = "NETBRIDA-SYSTEM-CFG"

	uptimeCommand = `echo "uptime=$(cut -d' ' -f1 /proc/uptime)"; ` +
		`echo "hostname=$(cat /proc/sys/kernel/hostname)"; echo "version=$(cat /etc/version)"; ` +
		`grep '^board.name=' /etc/board.info`
	// interfacesCommand prints name|operstate|flags|carrier|speed for each interface; ethtool knows the speed
	// of the Ethernet ports only.
	interfacesCommand = `for d in /sys/class/net/*; do n=${d##*/}; s=$(ethtool $n 2>/dev/null | grep Speed:); ` +
		`echo "$n|$(cat $d/operstate 2>/dev/null)|$(cat $d/flags 2>/dev/null)|$(cat $d/carrier 2>/dev/null)|` +
		`${s#*Speed: }"; done`
	backupCommand = "cat " + systemCfg + " 2>/dev/null"
	// snmpCommand prints snmp.status and whether the agent runs: airOS 8 runs tinysnmpd.
	snmpCommand = `sed -n 's/^snmp\.status=//p' ` + systemCfg + `; pidof tinysnmpd snmpd >/dev/null && ` +
		`echo running || echo stopped`
	uptimeProbe = "cat /proc/uptime"
	// clockCommand prints the time in UTC, which needs only POSIX formats, then the UTC offset and the date
	// as the radio shows it.
	clockCommand = `date -u '+%Y-%m-%dT%H:%M:%SZ'; date '+%z'; date`

	probeTimeout = 30 * time.Second
	backPause    = 30 * time.Second
	backRetry    = 10 * time.Second
	backLimit    = 10 * time.Minute
	saltLength   = 8
	// ifUp is IFF_UP of the interface flags: the interface is administratively up.
	ifUp = 0x1
)

var (
	// errRefused reports a password the radio refused.
	errRefused = errors.New("the radio refused the password")
	// errUnexpected reports an answer of the radio this package does not understand.
	errUnexpected = errors.New("unexpected answer from the radio")
	// cfgLine is a line of system.cfg: every line is key=value.
	cfgLine = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]*=`)
	// userName is what a user may hold to go into the sed and grep expressions of passwordScript.
	userName = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]{0,31}$`)
)

// sshRunner runs command on the radio with password and returns its output; errRefused marks a refused
// password.
type sshRunner func(ctx context.Context, password, command string, stdin io.Reader) (string, error)

// host is one radio and the way to reach it, which the tests replace.
type host struct {
	req *action.Request
	ssh sshRunner
	// firstPause, retry and limit pace the wait for the radio after a reboot.
	firstPause, retry, limit time.Duration
}

func newHost(req *action.Request) *host {
	return &host{
		req: req, firstPause: backPause, retry: backRetry, limit: backLimit,
		ssh: func(ctx context.Context, password, command string, stdin io.Reader) (string, error) {
			return runSSH(ctx, req, password, command, stdin, defaultTimeout)
		},
	}
}

func uniformSpecs() []*action.Spec {
	return []*action.Spec{
		uniform.CheckSpec(config.KindRadio, families(), " airOS: the console (default), by SSH.",
			func(ctx context.Context, req *action.Request) error { return newHost(req).check(ctx) }),
		linkSpec(),
		uniform.UptimeSpec(config.KindRadio, families(), "", func(ctx context.Context, req *action.Request) error {
			return newHost(req).uptime(ctx)
		}),
		uniform.InterfacesSpec(config.KindRadio, families(), " airOS keeps no port descriptions; the speed is "+
			"known for the Ethernet ports only.", func(ctx context.Context, req *action.Request) error {
			return newHost(req).interfaces(ctx)
		}),
		passwd.Spec(config.KindRadio, families(), func(ctx context.Context, req *action.Request) error {
			return passwd.Change(ctx, req, &radioDevice{host: newHost(req)})
		}),
		uniform.SNMPSpec(config.KindRadio, families(), " It sets snmp.status, saves to flash with cfgmtd and "+
			"applies it as the web does.", func(ctx context.Context, req *action.Request) error {
			return newHost(req).snmp(ctx)
		}),
		uniform.ClockSpec(config.KindRadio, families(), " airOS: date by SSH.",
			func(ctx context.Context, req *action.Request) error {
				return newHost(req).clock(ctx)
			}),
		uniform.RebootSpec(config.KindRadio, families(), "", func(ctx context.Context, req *action.Request) error {
			return newHost(req).reboot(ctx)
		}),
		uniform.BackupSpec(config.KindRadio, families(), " The file is /tmp/system.cfg, the running "+
			"configuration.", func(ctx context.Context, req *action.Request) error {
			return newHost(req).backup(ctx)
		}),
		uniform.RestoreSpec(config.KindRadio, families(), " It writes system.cfg, saves it to flash with cfgmtd "+
			"and reboots, as the web does.", func(ctx context.Context, req *action.Request) error {
			return newHost(req).restore(ctx)
		}),
	}
}

func (h *host) run(ctx context.Context, command string, stdin io.Reader) (string, error) {
	password, err := h.req.Password()
	if err != nil {
		return "", err
	}

	return h.ssh(ctx, password, command, stdin)
}

// script runs a shell script on the radio and fails with its output when it fails.
func (h *host) script(ctx context.Context, text string) (string, error) {
	output, err := h.run(ctx, "sh -s", strings.NewReader(text))
	if err != nil && strings.TrimSpace(output) != "" {
		err = fmt.Errorf("%w: %s", err, strings.TrimSpace(output))
	}

	return output, err
}

func (h *host) clock(ctx context.Context) error {
	reading, err := uniform.ReadClock(ctx, func(ctx context.Context) (uniform.Answer, error) {
		output, err := h.run(ctx, clockCommand, nil)
		if err != nil {
			return uniform.Answer{}, err
		}

		return radioClock(output)
	})
	if err != nil {
		return err
	}

	uniform.PrintClock(h.req, &reading)

	return nil
}

// radioClock reads the output of clockCommand. Without a UTC offset, the instant is still right but the zone
// of the radio is unknown, so it is shown in this host's zone with a note.
func radioClock(output string) (uniform.Answer, error) {
	lines := strings.Split(strings.TrimSpace(output), "\n")

	value, err := time.Parse(time.RFC3339, strings.TrimSpace(lines[0]))
	if err != nil {
		return uniform.Answer{}, fmt.Errorf("%w: no date in %q", errUnexpected, strings.TrimSpace(output))
	}

	reading := uniform.Answer{
		Time: value.In(uniform.HostZone()), Shown: "", Note: "the radio gave no UTC offset: its zone is not compared",
		Zoned: true,
	}

	const offsetLine, shownLine = 1, 2

	if len(lines) > offsetLine {
		// An unsupported %z comes back as it went.
		zone, parseErr := time.Parse("-0700", strings.TrimSpace(lines[offsetLine]))
		if parseErr == nil {
			_, offset := zone.Zone()
			reading.Time, reading.Note = value.In(time.FixedZone("", offset)), ""
		}
	}

	if len(lines) > shownLine {
		reading.Shown = strings.TrimSpace(lines[shownLine])
	}

	return reading, nil
}

func (h *host) uptime(ctx context.Context) error {
	output, err := h.run(ctx, uptimeCommand, nil)
	if err != nil {
		return err
	}

	values := keyValues(output)

	seconds, err := strconv.ParseFloat(values["uptime"], 64)
	if err != nil {
		return fmt.Errorf("%w: no uptime in %q", errUnexpected, strings.TrimSpace(output))
	}

	uniform.PrintSystem(h.req, uniform.System{
		Name: values["hostname"], Model: values["board.name"], Serial: "", Firmware: values["version"],
		Uptime: days(time.Duration(seconds * float64(time.Second))),
	})

	return nil
}

// keyValues reads the key=value lines of output; the first of each key wins.
func keyValues(output string) map[string]string {
	values := map[string]string{}

	for line := range strings.Lines(output) {
		key, value, found := strings.Cut(strings.TrimRight(line, "\r\n"), "=")
		if _, seen := values[key]; found && !seen {
			values[key] = strings.TrimSpace(value)
		}
	}

	return values
}

// days writes an uptime as days, hours and minutes.
func days(uptime time.Duration) string {
	const day = 24 * time.Hour

	count := func(value int64, unit string) string {
		if value == 1 {
			return "1 " + unit
		}

		return strconv.FormatInt(value, 10) + " " + unit + "s"
	}

	return count(int64(uptime/day), "day") + " " + count(int64(uptime%day/time.Hour), "hour") + " " +
		count(int64(uptime%time.Hour/time.Minute), "minute")
}

func (h *host) interfaces(ctx context.Context) error {
	output, err := h.run(ctx, interfacesCommand, nil)
	if err != nil {
		return err
	}

	ports := parsePorts(output)
	if len(ports) == 0 {
		return fmt.Errorf("%w: no interfaces in %q", errUnexpected, strings.TrimSpace(output))
	}

	return uniform.PrintPorts(h.req, ports)
}

// parsePorts reads the lines of interfacesCommand.
func parsePorts(output string) []uniform.Port {
	// The kernel creates these fallback devices with its tunnel and queueing modules; they carry no traffic.
	pseudo := []string{"lo", "gre0", "gretap0", "erspan0", "ip_vti0", "ip6tnl0", "sit0", "teql0", "tunl0"}

	var ports []uniform.Port

	for line := range strings.Lines(output) {
		fields := strings.Split(strings.TrimRight(line, "\r\n"), "|")
		if len(fields) != 5 || slices.Contains(pseudo, fields[0]) {
			continue
		}

		flags, err := strconv.ParseUint(strings.TrimPrefix(fields[2], "0x"), 16, 32)
		if err != nil {
			continue
		}

		status := uniform.StatusDown

		switch {
		case flags&ifUp == 0:
			status = uniform.StatusDisabled
		case fields[1] == "up", fields[1] == "unknown" && fields[3] == "1":
			// Bridges and the wireless devices report no operational state, only their carrier.
			status = uniform.StatusUp
		}

		speed := fields[4]
		if speed == "" || speed[0] < '0' || speed[0] > '9' {
			speed = ""
		}

		ports = append(
			ports,
			uniform.Port{Connection: "", Name: fields[0], Status: status, Speed: speed, Description: ""},
		)
	}

	return ports
}

func (h *host) backup(ctx context.Context) error {
	output, err := h.run(ctx, backupCommand, nil)
	if err != nil {
		return err
	}

	data := []byte(output)

	err = checkCfg(data)
	if err != nil {
		return err
	}

	path, err := uniform.SaveBackup(h.req, "-system.cfg", data)
	if err != nil {
		return err
	}

	h.req.Printf("%s: %s -> %s (%d bytes)", h.req.Name, systemCfg, path, len(data))

	return nil
}

func (h *host) restore(ctx context.Context) error {
	data, err := uniform.ReadRestore(h.req)
	if err != nil {
		return err
	}

	err = checkCfg(data)
	if err != nil {
		return fmt.Errorf("%w: %w", action.ErrArguments, err)
	}

	output, err := h.script(ctx, restoreScript(data))
	if err != nil {
		return err
	}

	h.req.Printf("%s: %s", h.req.Name, strings.Join(strings.Fields(output), " "))

	return h.waitBack(ctx)
}

// checkCfg refuses what is not a system.cfg of airOS: every line is key=value, and users.1.name is there.
func checkCfg(data []byte) error {
	text := string(data)
	user := false

	for line := range strings.Lines(text) {
		line = strings.TrimRight(line, "\n")
		if line != "" && !cfgLine.MatchString(line) {
			return fmt.Errorf("%w: not a system.cfg of airOS: %.40q is not key=value", errUnexpected, line)
		}

		user = user || strings.HasPrefix(line, "users.1.name=")
	}

	if !user {
		return fmt.Errorf("%w: not a system.cfg of airOS: it has no users.1.name", errUnexpected)
	}

	return nil
}

// restoreScript writes data, a system.cfg checkCfg accepted, as the running configuration, saves it to flash
// and reboots, as the web does after uploading a configuration. The file travels in a here-document, so it
// needs no second connection.
func restoreScript(data []byte) string {
	text := string(data)
	if !strings.HasSuffix(text, "\n") {
		text += "\n"
	}

	return fileLine + "cat > $f.new <<'" + cfgEnd + "'\n" + text + cfgEnd + "\n" +
		fmt.Sprintf("[ $(wc -c < $f.new) -eq %d ] || { echo \"the file arrived incomplete\"; rm -f $f.new; "+
			"exit 1; }\n", len(text)) +
		copyLine + "cat $f.new > $f && rm -f $f.new || exit 1\n" +
		saveOrRestore + rebootLine
}

func (h *host) reboot(ctx context.Context) error {
	output, err := h.script(ctx, rebootLine)
	if err != nil {
		return err
	}

	h.req.Printf("%s: %s (%s)", h.req.Name, strings.TrimSpace(output), time.Now().Format(time.TimeOnly))

	return h.waitBack(ctx)
}

// waitBack waits until the radio answers by SSH again with an uptime shorter than the wait, so that the
// radio has really restarted.
func (h *host) waitBack(ctx context.Context) error {
	start := time.Now()

	err := sleep.For(ctx, h.firstPause)

	for err == nil {
		probeErr := h.probe(ctx, start)
		if probeErr == nil {
			h.req.Printf("%s: answers after %s", h.req.Name, time.Since(start).Round(time.Second))

			return nil
		}

		if errors.Is(probeErr, errRefused) {
			return fmt.Errorf("%w (did the restored file change it?)", probeErr)
		}

		if time.Since(start) > h.limit {
			return fmt.Errorf("%w: %s has not restarted after %s: %w", errUnexpected, h.req.Name, h.limit, probeErr)
		}

		err = sleep.For(ctx, h.retry)
	}

	return err
}

func (h *host) probe(ctx context.Context, start time.Time) error {
	ctx, cancel := context.WithTimeout(ctx, probeTimeout)
	defer cancel()

	output, err := h.run(ctx, uptimeProbe, nil)
	if err != nil {
		return err
	}

	fields := strings.Fields(output)
	if len(fields) == 0 {
		return fmt.Errorf("%w: no uptime in %q", errUnexpected, output)
	}

	seconds, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return fmt.Errorf("%w: no uptime in %q", errUnexpected, output)
	}

	if uptime := time.Duration(seconds * float64(time.Second)); uptime > time.Since(start) {
		return fmt.Errorf("%w: still up for %s", errUnexpected, days(uptime))
	}

	return nil
}

func (h *host) snmp(ctx context.Context) error {
	state, err := uniform.State(h.req)
	if err != nil {
		return err
	}

	if state == uniform.StateShow {
		output, runErr := h.run(ctx, snmpCommand, nil)
		if runErr != nil {
			return runErr
		}

		lines := strings.Fields(output)
		if len(lines) == 0 || len(lines) > 2 {
			return fmt.Errorf("%w: %q", errUnexpected, strings.TrimSpace(output))
		}

		status := "disabled"
		if len(lines) == 2 { //nolint:mnd // The status is there.
			status = lines[0]
		}

		h.req.Printf("%s: snmp %s (agent %s)", h.req.Name, status, lines[len(lines)-1])

		return nil
	}

	output, err := h.script(ctx, snmpScript(state+"d"))
	if err != nil {
		return err
	}

	h.req.Printf("%s: %s", h.req.Name, strings.TrimSpace(output))

	return nil
}

// snmpScript sets snmp.status to status, enabled or disabled, then saves and applies; it leaves the flash
// alone when the status is already that. When the flash takes no change it puts the running configuration back, or
// the next run would find the status there and never save it.
func snmpScript(status string) string {
	return fileLine + "grep -q '^snmp\\.status=" + status + "$' $f && { echo \"snmp.status is already " +
		status + "\"; exit 0; }\n" + copyLine + setLine("snmp.status", status) + "diff $f.antes $f\n" +
		saveOrRestore + applyLine
}

// radioDevice changes the password of the configured user in system.cfg and /etc/passwd, which dropbear
// reads at each login, so the new password works without restarting anything.
type radioDevice struct{ host *host }

//nolint:ireturn // passwd.Change works with any device type.
func (d *radioDevice) Login(ctx context.Context, password string) (passwd.Session, error) {
	_, err := d.host.ssh(ctx, password, "true", nil)
	if err != nil {
		return nil, err
	}

	return &radioSession{host: d.host, password: password}, nil
}

func (*radioDevice) Refused(err error) bool { return errors.Is(err, errRefused) }

type radioSession struct {
	host     *host
	password string
}

func (s *radioSession) Change(ctx context.Context, user, _, next string) error {
	if !userName.MatchString(user) {
		return fmt.Errorf("%w: the user must be letters, digits, '.', '_' and '-', up to 32", action.ErrArguments)
	}

	output, err := s.host.ssh(ctx, s.password, "sh -s",
		strings.NewReader(passwordScript(user, md5Crypt(next, rand.Text()[:saltLength]))))
	if err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(output))
	}

	return nil
}

func (s *radioSession) Save(ctx context.Context) error {
	output, err := s.host.ssh(ctx, s.password, "sh -s", strings.NewReader(fileLine+saveLine))
	if err != nil {
		return fmt.Errorf("%w: %s", err, strings.TrimSpace(output))
	}

	return nil
}

func (*radioSession) Close(context.Context) error { return nil }

// passwordScript puts hash as the password of user in the running system.cfg and in /etc/passwd. Save
// writes it to flash once the new password has worked. hash, of the crypt alphabet and '$', goes inside
// single quotes.
func passwordScript(user, hash string) string {
	pattern := strings.ReplaceAll(user, ".", `\.`)

	return fileLine + "p=/etc/passwd\n" +
		`n=$(sed -n 's/^users\.\([0-9]*\)\.name=` + pattern + `$/\1/p' $f | head -n 1)` + "\n" +
		`[ -n "$n" ] || { echo "no user ` + user + ` in system.cfg"; exit 1; }` + "\n" +
		`grep -q '^users\.'"$n"'\.password=[$]1[$]' $f || { echo "the password of ` + user +
		` in system.cfg is not an MD5-crypt hash"; exit 1; }` + "\n" +
		`grep -q '^` + pattern + `:' $p || { echo "no user ` + user + ` in $p"; exit 1; }` + "\n" +
		copyLine +
		`sed -i 's|^users\.'"$n"'\.password=.*|users.'"$n"'.password=` + hash + `|' $f || exit 1` + "\n" +
		`sed -i 's|^` + pattern + `:[^:]*:|` + user + `:` + hash + `:|' $p || exit 1` + "\n" +
		"echo changed\n"
}
