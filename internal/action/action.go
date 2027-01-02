// Package action describes the functions netbrida runs on each kind of device and on the network, defined
// once so the command line and the MCP server offer the same functions with the same parameters.
package action

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"regexp"
	"slices"
	"strings"

	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/hostlookup"
	"github.com/inode64/netbrida/internal/secret"
)

// nameLike matches the words of a text that may be the name of a device.
var nameLike = regexp.MustCompile(`[A-Za-z0-9._-]+`)

// DefaultBackups is where backups go when the configuration names no directory.
const DefaultBackups = "/var/lib/netbrida/backups"

// DefaultState is where LAN audits and address lookups keep observations when no directory is configured.
const DefaultState = "/var/lib/netbrida/state"

// Errors returned before a function runs.
var (
	ErrDenied      = errors.New("access denied")
	ErrUnsupported = errors.New("function not supported")
	ErrArguments   = errors.New("invalid arguments")
	// ErrNoCommunity stops a function that reads by SNMP when the configuration has no community.
	ErrNoCommunity = errors.New("no SNMP community: set community or community_file in global.snmp or in " +
		"the snmp of the device")
	// ErrFindings ends a run that worked and found problems it was asked to fail on, such as devices down,
	// for monitoring that only reads the exit status.
	ErrFindings = errors.New("problems found")
)

// Spec is one function: what it does, on which devices, at which access level and with which parameters.
type Spec struct {
	// Run does the work; progress and results go to the request output.
	Run func(ctx context.Context, req *Request) error
	// Change is set on a function that only reads unless its arguments ask it to change the device, such as
	// power with on or off: Level is then the level of reading, and Change says which arguments need more.
	Change  *Change
	Kind    config.Kind
	Name    string
	Summary string
	// Families lists the families that implement the function; empty means every family of Kind.
	Families []string
	Params   []Param
	Level    config.Level
}

// Change is the level a function needs when its arguments ask for a change.
type Change struct {
	// Asked reports whether args ask for a change. Arguments it does not recognize must count as a change,
	// so a mistyped value is refused by the level before the function sees it.
	Asked func(args Args) bool
	Level config.Level
}

// Needs is the level a run with args needs.
func (s *Spec) Needs(args Args) config.Level {
	if s.Change != nil && s.Change.Asked(args) {
		return s.Change.Level
	}

	return s.Level
}

// Top is the highest level the function may need.
func (s *Spec) Top() config.Level {
	if s.Change != nil {
		return max(s.Level, s.Change.Level)
	}

	return s.Level
}

// Supports reports whether family implements the function.
func (s *Spec) Supports(family string) bool {
	return len(s.Families) == 0 || slices.Contains(s.Families, family)
}

// Tool is the MCP tool name: the kind and the function, with underscores.
func (s *Spec) Tool() string {
	return string(s.Kind) + "_" + strings.ReplaceAll(s.Name, "-", "_")
}

// Request is the input of one run of a function.
type Request struct {
	out    io.Writer
	outErr error
	// progress receives each line of output, masked, for a client that shows progress; nil when none does.
	progress func(line string)
	// access is the access the caller has on each device; nil grants every device the run's own limit.
	access func(device *config.Device) config.Level
	// sessions keeps logged-in sessions between runs; nil when runs log out at the end (the command line).
	sessions *sessions
	// resolve finds the family of a device whose configuration names none, as runs on it do.
	resolve Resolver
	// call runs a function on a configured device for a network function; nil outside a catalog run.
	call   func(ctx context.Context, device, function string, args Args, out io.Writer) error
	Config *config.Config
	// Device is nil for network functions.
	Device *config.Device
	Masker *secret.Masker
	Args   Args
	// Name is the device name, Family its resolved family.
	Name   string
	Family string
	// needs is the level this run needs: a run that changes the device at admin level logs in on its own
	// and leaves no session, and only a run that reads may log in again when a kept session fails.
	needs config.Level
}

// NewRequest prepares a run whose output goes, masked, through masker.
func NewRequest(cfg *config.Config, name string, device *config.Device, args Args, masker *secret.Masker) *Request {
	return &Request{
		out: masker, outErr: nil, progress: nil, access: nil, sessions: nil, resolve: nil, call: nil, Config: cfg,
		Device: device, Masker: masker, Args: args, Name: name, Family: "", needs: config.LevelAdmin,
	}
}

// Printf writes one line of output; a write error is kept for Err. A client that shows progress also
// receives the line as it is written, so steps of a long run, such as a reboot, reach it before the end.
func (r *Request) Printf(format string, args ...any) {
	line := fmt.Sprintf(format, args...)

	_, err := io.WriteString(r.out, line+"\n")
	if err != nil && r.outErr == nil {
		r.outErr = err
	}

	r.Statusf("%s", line)
}

// Statusf tells a client that shows progress how a long run goes, such as how many addresses a sweep has
// asked, without adding to the output.
func (r *Request) Statusf(format string, args ...any) {
	if r.progress != nil {
		r.progress(r.Masker.Mask(fmt.Sprintf(format, args...)))
	}
}

// Reads reports whether the caller may read device, for network functions that look at many devices: the
// MCP server only shows the devices the configuration grants its clients.
func (r *Request) Reads(device *config.Device) bool {
	return r.Allows(device, config.LevelRead)
}

// LookupConfig is the configuration to look up a name the caller gave in. It leaves out a device of that name the
// caller may not read: its address would tell what the configuration hides, so the name is like one nobody knows.
func (r *Request) LookupConfig(name string) *config.Config {
	device, err := r.Config.Device(name)
	if err != nil || r.Reads(device) {
		return r.Config
	}

	without := *r.Config
	without.Devices = maps.Clone(without.Devices)
	delete(without.Devices, name)

	return &without
}

// HiddenDevice replaces a device name the caller may not read in a stored report.
const HiddenDevice = "(a device you may not read)"

// HideUnread is what a function does to a text kept from runs with more access than the caller, such as those of the
// monitor, before it shows it: it takes out the names of the devices the caller may not read.
func (r *Request) HideUnread() func(text string) string {
	hidden := map[string]bool{}

	for _, name := range r.Config.Names() {
		device, err := r.Config.Device(name)
		hidden[name] = err == nil && !r.Reads(device)
	}

	return func(text string) string {
		return nameLike.ReplaceAllStringFunc(text, func(word string) string {
			// A name may end in a dot, but one more likely ends the sentence.
			if name := strings.TrimRight(word, "."); !hidden[word] && !hidden[name] {
				return word
			}

			return HiddenDevice
		})
	}
}

// Allows reports whether the caller has at least level on device, such as backup access to see its backups.
func (r *Request) Allows(device *config.Device, level config.Level) bool {
	if r.access == nil {
		return true
	}

	return r.access(device) >= level
}

// FamilyOf returns the family of the named device: the configured one, else the one its web or its kind
// tells, without logging in. Network functions that look at many devices use it.
func (r *Request) FamilyOf(ctx context.Context, name string, device *config.Device) (string, error) {
	if device.Family != "" || r.resolve == nil {
		return device.Family, nil
	}

	return r.resolve(ctx, r.Config, name, device)
}

// Call runs function on the named device for a network function that checks many devices, with the access
// the caller has on that device and no more than this run allows, writing its masked output to out.
func (r *Request) Call(ctx context.Context, device, function string, args Args, out io.Writer) error {
	if r.call == nil {
		return fmt.Errorf("%w: %s runs outside a catalog", ErrUnsupported, function)
	}

	return r.call(ctx, device, function, args, out)
}

// Write copies raw output, such as a console transcript.
func (r *Request) Write(data []byte) (int, error) {
	n, err := r.out.Write(data)
	if err != nil {
		return n, fmt.Errorf("write output: %w", err)
	}

	return n, nil
}

// Err reports the first output write error.
func (r *Request) Err() error { return r.outErr }

// Address is the device address.
func (r *Request) Address() string { return r.Device.Address }

// Host is the address without the port of the web it may name, as for a device behind a port forward: what the
// other services of the device, such as its console, answer on.
func (r *Request) Host() string {
	host, _ := r.Device.HostPort("")

	return host
}

// User is the user for the device.
func (r *Request) User() string { return r.Config.User(r.Device) }

// Password reads the password for the device and hides it in the output from then on.
func (r *Request) Password() (string, error) {
	password, err := r.Config.Password(r.Device)
	if err != nil {
		return "", fmt.Errorf("password for %s: %w", r.Name, err)
	}

	r.Masker.Add(password, "<PASSWORD>")

	return password, nil
}

// OwnPassword is Password for the web of a device that takes only a password of its own entry: the global one
// is the switches', and a refused login counts toward a lockout.
func (r *Request) OwnPassword() (string, error) {
	if !r.Device.OwnPassword() {
		return "", fmt.Errorf("%w: %s logs in to its web only with a password of its own in the configuration",
			ErrUnsupported, r.Name)
	}

	return r.Password()
}

// SNMPCommunity reads the SNMP community of the device of the function, or that of the network for one without a
// device, and hides it in the output. It is ErrNoCommunity when the configuration has none.
func (r *Request) SNMPCommunity() (string, error) { return r.SNMPCommunityOf(r.Device) }

// SNMPCommunityOf is SNMPCommunity for a function that asks several devices.
func (r *Request) SNMPCommunityOf(device *config.Device) (string, error) {
	community, err := r.Config.Community(device)
	if errors.Is(err, config.ErrEmptySecret) {
		return "", fmt.Errorf("%w: snmp community: %w", ErrNoCommunity, err)
	}

	if err != nil {
		return "", fmt.Errorf("snmp community: %w", err)
	}

	if community == "" {
		return "", ErrNoCommunity
	}

	r.Masker.Add(community, "<COMMUNITY>")

	return community, nil
}

// Backups is the directory for backup files.
func (r *Request) Backups() string { return BackupsDir(r.Config) }

// BackupsDir is the backups directory of a configuration: the one it names, else DefaultBackups.
func BackupsDir(cfg *config.Config) string { return cmp.Or(cfg.Global.Backups, DefaultBackups) }

// State is the directory where LAN audits and address lookups keep their observations.
func (r *Request) State() string { return StateDir(r.Config) }

// StateDir is the state directory of a configuration: the one it names, else DefaultState.
func StateDir(cfg *config.Config) string { return cmp.Or(cfg.Global.State, DefaultState) }

// Server is the address the device uses to reach this host: the configured one, else the source address
// of the route to the device, as ip route get reports it.
func (r *Request) Server(ctx context.Context) (string, error) {
	if r.Config.Global.Server != "" {
		return r.Config.Global.Server, nil
	}

	// Connecting a UDP socket only selects the route; nothing is sent.
	var dialer net.Dialer

	conn, err := hostlookup.Dial(ctx, &dialer, "udp4", net.JoinHostPort(r.Host(), "9"))
	if err != nil {
		return "", fmt.Errorf("route to %s: %w", r.Address(), err)
	}

	local, isUDP := conn.LocalAddr().(*net.UDPAddr)

	closeErr := conn.Close()
	if closeErr != nil {
		return "", fmt.Errorf("route to %s: %w", r.Address(), closeErr)
	}

	if !isUDP {
		return "", fmt.Errorf("route to %s: %w: no IPv4 source address", r.Address(), ErrUnsupported)
	}

	return local.IP.String(), nil
}
