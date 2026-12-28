package phone

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/reach"
	"github.com/inode64/netbrida/internal/device/uniform"
)

// Parameters of the web functions.
const (
	paramImage   = "image"
	paramServers = "servers"
	// dhcpServers is the servers value that gives the phone back the DNS servers of DHCP.
	dhcpServers = "dhcp"
	// webSession is the kind of session the web functions keep between runs.
	webSession = "web"
)

// Waits after a reboot: phones leave the network within seconds and boot in a minute or two; one that
// installs firmware writes it first, which takes minutes more.
const (
	rebootDown  = 2 * time.Minute
	rebootUp    = 5 * time.Minute
	upgradeDown = 10 * time.Minute
	upgradeUp   = 10 * time.Minute
)

// Errors of the web functions.
var (
	// errLogin reports a password the phone refused: the functions never try again, since Yealink locks its
	// web after a few refused logins.
	errLogin = errors.New("the phone refused the login")
	// errBusy reports a phone in a call, which a reboot or a firmware install would cut.
	errBusy = errors.New("the phone is in a call")
	// errAnswer reports an answer of the web that is not what its pages expect.
	errAnswer = errors.New("unexpected answer of the phone's web")
	// errUnchanged reports a firmware install after which the phone runs the same version.
	errUnchanged = errors.New("the phone runs the same firmware after the install")
)

// webFamilies are the families whose web netbrida manages: Panasonic phones keep theirs off.
func webFamilies() []string { return []string{Yealink, Grandstream} }

// line is one SIP account of a phone or one port of an adapter.
type line struct {
	name, user, server, state string
}

// state is what the status page of a phone shows.
type state struct {
	model, firmware, mac, uptime, address, mask, gateway string
	dns                                                  []string
	lines                                                []line
	talking                                              bool
}

// dnsSetting is how a phone is set to find its DNS servers: with DHCP, servers replace the ones DHCP gives
// when set; with a static address they are the only ones.
type dnsSetting struct {
	servers []string
	dhcp    bool
}

// traits are what the functions need to know of the web of a phone.
type traits struct {
	// port is the port the web answers on, by which a reboot is watched.
	port string
	// servers is how many DNS servers it takes, which on some phones depends on the address mode the last
	// read of the DNS setting found.
	servers int
	// dnsReboot reports a DNS change that waits for the next start.
	dnsReboot bool
}

// suffixes are the ends of the names of the configuration files and the firmware images a family takes.
func suffixes(family string) (string, string) {
	if family == Grandstream {
		return gsBackup, gsImage
	}

	return yealinkBackup, yealinkImage
}

// managed is the web of one phone with a session logged in. Close logs out, except after a reboot, a
// firmware install or a restore, which end the session on the phone.
type managed interface {
	action.Session
	status(ctx context.Context) (*state, error)
	reboot(ctx context.Context) error
	upgrade(ctx context.Context, name string, image []byte) error
	dns(ctx context.Context) (*dnsSetting, error)
	setDNS(ctx context.Context, setting *dnsSetting) error
	backup(ctx context.Context) ([]byte, error)
	restore(ctx context.Context, data []byte) error
	traits() traits
}

// open logs in to the web of the phone of req.
type open func(ctx context.Context, req *action.Request) (managed, error)

// bounce waits for the phone of req to leave the network and answer again on port.
type bounce func(ctx context.Context, req *action.Request, port string, down, up time.Duration) error

// openWeb logs in with the phone's own password only: Yealink locks its web after a few refused logins.
//
//nolint:ireturn // Each family logs in to its own web.
func openWeb(ctx context.Context, req *action.Request) (managed, error) {
	password, err := req.OwnPassword()
	if err != nil {
		return nil, err
	}

	switch req.Family {
	case Yealink:
		return openYealink(ctx, req, password)
	case Grandstream:
		return openGrandstream(ctx, req, password)
	default:
		return nil, fmt.Errorf("%w: netbrida manages no web of %s phones", action.ErrUnsupported, req.Family)
	}
}

// waitBack is the bounce of a real phone.
func waitBack(ctx context.Context, req *action.Request, port string, down, up time.Duration) error {
	return reach.Bounce(ctx, req, port, down, up)
}

func (p *phones) webSpecs() []*action.Spec {
	families := webFamilies()
	note := " Phones: Yealink T2xG (servlet web, over HTTPS from firmware 69.86) and T4xU and later (over HTTPS), " +
		"and Grandstream HT81x adapters, with the password of the device's own entry, never the global one; a " +
		"single attempt, since Yealink locks its web after a few refused logins."

	return []*action.Spec{
		uniform.CheckSpec(config.KindPhone, families, note, p.check),
		{
			Run: p.status, Kind: config.KindPhone, Name: "status", Families: families, Change: nil, Params: nil,
			Level: config.LevelRead,
			Summary: "Read the status page of the phone's web: model, firmware, MAC address, uptime, the IPv4 " +
				"address, whether it is in a call and each SIP account (Yealink) or port (Grandstream) with its " +
				"user and registration state; on Yealink also the mask, gateway and DNS servers in use and the " +
				"server of each account." + note,
		},
		uniform.RebootSpec(config.KindPhone, families, " Refuses a phone in a call. Watches the web port."+note,
			p.reboot),
		{
			Run: p.firmware, Kind: config.KindPhone, Name: "firmware", Families: families, Change: nil,
			Level: config.LevelAdmin,
			Params: []action.Param{{
				Name: paramImage, Type: action.String, Required: true,
				Description: "Firmware file on this host: a .rom of the phone's model for Yealink, a .bin " +
					"for Grandstream.",
			}},
			Summary: "Install a firmware image from this host through the phone's web, as its upgrade page " +
				"does, wait for the phone to write it, restart and answer again, and show the firmware " +
				"before and after; a phone that comes back with the same version fails. Refuses a phone in a " +
				"call; take a backup first." + note,
		},
		{
			Run: p.dnsServers, Kind: config.KindPhone, Name: "dns", Families: families, Level: config.LevelRead,
			Change: &action.Change{Level: config.LevelAdmin, Asked: func(args action.Args) bool {
				return args.Has(paramServers)
			}},
			Params: []action.Param{{
				Name: paramServers, Type: action.String, Required: false,
				Description: "Comma-separated IPv4 DNS servers to set (two at most on Yealink, four on " +
					"Grandstream with DHCP, two with a static address), or dhcp to go back to those of DHCP; " +
					"without it the function only shows the setting.",
			}},
			Summary: "Show how the phone finds its DNS servers, from DHCP or set by hand, and the ones in use; " +
				"with servers, set them, replacing those of DHCP when it takes its address by DHCP, and read " +
				"the setting back. Refuses a phone in a call. Yealink T2xG, a T4xU with a web before 86 " +
				"and Grandstream apply the change at their next start, which the output says; reboot then." + note,
		},
		uniform.BackupSpec(config.KindPhone, families, " Yealink: the encrypted config.bin of its "+
			"configuration page; Grandstream: the text configuration of P values, SIP passwords included."+note,
			p.backup),
		uniform.RestoreSpec(config.KindPhone, families, " Yealink takes a config.bin and Grandstream a .cfg "+
			"from backup; both restart to apply it, and the function waits until the phone answers again. "+
			"Refuses a phone in a call."+note, p.restore),
	}
}

// with runs work logged in to the web of the phone, with the session an earlier run left when the process
// keeps them: Yealink locks its web after a few logins.
func (p *phones) with(ctx context.Context, req *action.Request, work func(phone managed) error) error {
	return action.Keep(ctx, req, webSession, func(ctx context.Context) (managed, error) {
		return p.open(ctx, req)
	}, work)
}

func (p *phones) check(ctx context.Context, req *action.Request) error {
	via, err := uniform.CheckVia(req, uniform.ViaWeb)
	if err != nil {
		return err
	}

	if via != uniform.ViaWeb {
		return uniform.NoCheck(req, via)
	}

	// The point is a login: a session an earlier call left proves nothing about the password.
	req.Release(ctx)

	return p.with(ctx, req, func(managed) error {
		req.Printf("%s: web login OK", req.Name)

		return nil
	})
}

func (p *phones) status(ctx context.Context, req *action.Request) error {
	return p.with(ctx, req, func(phone managed) error {
		current, err := phone.status(ctx)
		if err != nil {
			return err
		}

		printState(req, current)

		return nil
	})
}

func printState(req *action.Request, current *state) {
	uniform.PrintSystem(req, uniform.System{
		Name: "", Model: current.model, Serial: "", Firmware: current.firmware, Uptime: current.uptime,
	})

	for _, field := range [...]struct{ label, value string }{
		{"mac", current.mac},
		{"address", current.address},
		{"mask", current.mask},
		{"gateway", current.gateway},
		{"dns", strings.Join(current.dns, ", ")},
	} {
		if field.value != "" {
			req.Printf("%s: %s", field.label, field.value)
		}
	}

	call := "none"
	if current.talking {
		call = "in progress"
	}

	req.Printf("call: %s", call)

	if len(current.lines) == 0 {
		return
	}

	rows := [][]string{{"LINE", "USER", "SERVER", "STATE"}}
	for _, account := range current.lines {
		rows = append(rows, []string{
			account.name, cmp.Or(account.user, "-"), cmp.Or(account.server, "-"), account.state,
		})
	}

	_ = uniform.PrintTable(req, rows) //nolint:errcheck // A write error is kept for Err.
}

// idle reads the status and refuses a phone in a call.
func idle(ctx context.Context, req *action.Request, phone managed) (*state, error) {
	current, err := phone.status(ctx)
	if err != nil {
		return nil, err
	}

	if current.talking {
		return nil, fmt.Errorf("%w: %s; try again once it hangs up", errBusy, req.Name)
	}

	return current, nil
}

func (p *phones) reboot(ctx context.Context, req *action.Request) error {
	port := ""

	err := p.with(ctx, req, func(phone managed) error {
		_, busy := idle(ctx, req, phone)
		if busy != nil {
			return busy
		}

		port = phone.traits().port

		return phone.reboot(ctx)
	})
	if err != nil {
		return err
	}

	req.Printf("%s: reboot asked", req.Name)

	return p.bounce(ctx, req, port, rebootDown, rebootUp)
}

func (p *phones) firmware(ctx context.Context, req *action.Request) error {
	path := req.Args.String(paramImage)

	image, err := os.ReadFile(path) //nolint:gosec // The operator names the image on this host.
	if err != nil {
		return fmt.Errorf("%w: %w", action.ErrArguments, err)
	}

	_, suffix := suffixes(req.Family)
	if !strings.EqualFold(filepath.Ext(path), suffix) {
		return fmt.Errorf("%w: %s takes %s firmware images, not %s", action.ErrArguments, req.Name, suffix,
			filepath.Base(path))
	}

	if len(image) == 0 {
		return fmt.Errorf("%w: %s is empty", action.ErrArguments, filepath.Base(path))
	}

	before, port := "", ""

	err = p.with(ctx, req, func(phone managed) error {
		current, busy := idle(ctx, req, phone)
		if busy != nil {
			return busy
		}

		before, port = current.firmware, phone.traits().port
		req.Printf("%s: firmware %s; sending %s (%d bytes)", req.Name, before, filepath.Base(path), len(image))

		return phone.upgrade(ctx, filepath.Base(path), image)
	})
	if err != nil {
		return err
	}

	req.Printf("%s: image accepted; it writes it and restarts", req.Name)

	err = p.bounce(ctx, req, port, upgradeDown, upgradeUp)
	if err != nil {
		return err
	}

	return p.with(ctx, req, func(phone managed) error {
		current, read := phone.status(ctx)
		if read != nil {
			return read
		}

		if current.firmware == before {
			return fmt.Errorf("%s: %w (%s)", req.Name, errUnchanged, before)
		}

		req.Printf("%s: firmware %s -> %s", req.Name, before, current.firmware)

		return nil
	})
}

func (p *phones) dnsServers(ctx context.Context, req *action.Request) error {
	var wanted []string

	if req.Args.Has(paramServers) {
		var err error

		wanted, err = parseServers(req.Args.String(paramServers))
		if err != nil {
			return err
		}
	}

	return p.with(ctx, req, func(phone managed) error {
		if req.Args.Has(paramServers) {
			return setServers(ctx, req, phone, wanted)
		}

		setting, err := phone.dns(ctx)
		if err != nil {
			return err
		}

		printDNS(req, setting)

		current, err := phone.status(ctx)
		if err != nil {
			return err
		}

		if len(current.dns) > 0 {
			req.Printf("in use: %s", strings.Join(current.dns, ", "))
		}

		return nil
	})
}

// setServers sets the DNS servers wanted, none for those of DHCP, and reads them back.
func setServers(ctx context.Context, req *action.Request, phone managed, wanted []string) error {
	// Some phones restart their network to apply the change, which would cut a call.
	_, err := idle(ctx, req, phone)
	if err != nil {
		return err
	}

	current, err := phone.dns(ctx)
	if err != nil {
		return err
	}

	err = accepts(current.dhcp, phone.traits().servers, wanted)
	if err != nil {
		return err
	}

	err = phone.setDNS(ctx, &dnsSetting{servers: wanted, dhcp: current.dhcp})
	if err != nil {
		return err
	}

	written, err := phone.dns(ctx)
	if err != nil {
		return err
	}

	if !slices.Equal(written.servers, wanted) {
		return fmt.Errorf("%w: %s kept DNS servers %q, not %q", errAnswer, req.Name,
			strings.Join(written.servers, ","), strings.Join(wanted, ","))
	}

	printDNS(req, written)

	if phone.traits().dnsReboot {
		req.Printf("%s applies it at its next start: reboot it to use it now", req.Name)
	}

	return nil
}

func printDNS(req *action.Request, setting *dnsSetting) {
	switch {
	case setting.dhcp && len(setting.servers) == 0:
		req.Printf("address: DHCP; DNS servers: those of DHCP")
	case setting.dhcp:
		req.Printf("address: DHCP; DNS servers set by hand: %s", strings.Join(setting.servers, ", "))
	default:
		req.Printf("address: not from DHCP; DNS servers: %s", strings.Join(setting.servers, ", "))
	}
}

// parseServers reads the servers argument: IPv4 addresses, or dhcp, which is no server.
func parseServers(value string) ([]string, error) {
	if strings.EqualFold(strings.TrimSpace(value), dhcpServers) {
		return nil, nil
	}

	var servers []string

	for field := range strings.SplitSeq(value, ",") {
		address := net.ParseIP(strings.TrimSpace(field)).To4()
		if address == nil || address.IsUnspecified() {
			return nil, fmt.Errorf("%w: %q is no IPv4 DNS server", action.ErrArguments, strings.TrimSpace(field))
		}

		if slices.Contains(servers, address.String()) {
			return nil, fmt.Errorf("%w: %s is given twice", action.ErrArguments, address)
		}

		servers = append(servers, address.String())
	}

	return servers, nil
}

// accepts tells whether a phone that takes most servers can use them: only one with its address from DHCP can go
// back to the servers of DHCP, which none asks for.
func accepts(dhcp bool, most int, servers []string) error {
	if len(servers) == 0 && !dhcp {
		return fmt.Errorf("%w: the address of the phone is not from DHCP: it has no DNS servers of DHCP to go back to",
			action.ErrArguments)
	}

	if len(servers) > most {
		return fmt.Errorf("%w: the phone takes %d DNS servers at most, not %d", action.ErrArguments, most,
			len(servers))
	}

	return nil
}

func (p *phones) backup(ctx context.Context, req *action.Request) error {
	return p.with(ctx, req, func(phone managed) error {
		data, err := phone.backup(ctx)
		if err != nil {
			return err
		}

		suffix, _ := suffixes(req.Family)

		path, err := uniform.SaveBackup(req, suffix, data)
		if err != nil {
			return err
		}

		req.Printf("%s: configuration saved in %s (%d bytes)", req.Name, path, len(data))

		return nil
	})
}

func (p *phones) restore(ctx context.Context, req *action.Request) error {
	data, err := uniform.ReadRestore(req)
	if err != nil {
		return err
	}

	name := req.Args.String(uniform.ParamFile)

	suffix, _ := suffixes(req.Family)
	if !strings.EqualFold(filepath.Ext(name), suffix) {
		return fmt.Errorf("%w: %s takes %s configurations, not %s", action.ErrArguments, req.Name, suffix,
			filepath.Base(name))
	}

	// The directory of the backups holds those of the other devices, some with the same extension.
	if isPage(data) || req.Family == Grandstream && !hasPValues(data) {
		return fmt.Errorf("%w: %s is no configuration of a %s", action.ErrArguments, filepath.Base(name), req.Family)
	}

	port := ""

	err = p.with(ctx, req, func(phone managed) error {
		_, busy := idle(ctx, req, phone)
		if busy != nil {
			return busy
		}

		port = phone.traits().port

		return phone.restore(ctx, data)
	})
	if err != nil {
		return err
	}

	req.Printf("%s: configuration sent; it restarts to apply it", req.Name)

	return p.bounce(ctx, req, port, rebootDown, rebootUp)
}
