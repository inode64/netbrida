// Package network holds the functions that act on the network rather than on one configured device: the
// summaries and runs over the fleet, where a device hangs, the audits of the LAN, discovery of Hikvision
// devices, SNMP sweeps and walks, and offline work on walks (snmprec conversion, sanitizing for public
// fixtures, and what LibreNMS does not read). Walks and backups go to the backups directory and the LAN
// audits keep their state in the state directory; they also read the ARP table of this host.
package network

import (
	"context"
	"fmt"
	"net/netip"
	"sync"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/reach"
	"github.com/inode64/netbrida/internal/leases"
	"github.com/inode64/netbrida/internal/sleep"
	"github.com/inode64/netbrida/internal/transport/dhcpprobe"
	"github.com/inode64/netbrida/internal/transport/sipclient"
	"github.com/inode64/netbrida/internal/transport/snmpclient"
	"github.com/inode64/netbrida/internal/transport/sshclient"
	"github.com/inode64/netbrida/internal/transport/web"
)

type functions struct {
	connect snmpclient.Connect
	// probe reports whether a host accepts TCP connections on a port; tests replace it.
	probe func(ctx context.Context, host, port string) bool
	// sip asks a phone by SIP OPTIONS on a port, for a user if it needs one.
	sip func(ctx context.Context, host, port, user string) (*sipclient.Answer, error)
	// own lists the interfaces of this host, now tells the time and wait pauses; tests replace them.
	own  func() ([]ownInterface, error)
	now  func() time.Time
	wait func(ctx context.Context, wait time.Duration) error
	// listen opens the captures of an interface: its ARP, its neighbor discovery and its redirects.
	listen func(name string) ([]frameSource, error)
	// knock asks by ARP who holds each address, and waits for the answers.
	knock func(ctx context.Context, targets []netip.Addr) error
	// dhcp broadcasts a DHCP discover on an interface and returns the offers; dns asks addresses whether they
	// answer DNS and returns the response code of each that did.
	dhcp func(ctx context.Context, name string, wait time.Duration) ([]dhcpprobe.Offer, error)
	// ipv6 asks an interface for its IPv6 routers and DHCPv6 servers.
	ipv6 func(ctx context.Context, name string, wait time.Duration) (*dhcpprobe.Heard, error)
	dns  func(ctx context.Context, targets []netip.Addr) (map[netip.Addr]int, error)
	// poison asks from each source by LLMNR, NBT-NS and mDNS for names no host holds, and returns who answered.
	poison func(ctx context.Context, sources []nameSource, wait time.Duration) (*nameProbe, error)
	// hostKey reads the SSH host key of a device, certificate the certificate of its HTTPS, and redirects tells
	// whether its web on a port only sends the browser to HTTPS.
	hostKey     func(ctx context.Context, host string, options *sshclient.Options) (sshclient.HostKey, error)
	certificate func(ctx context.Context, host, port string) (web.Certificate, error)
	redirects   func(ctx context.Context, host, port string) bool
	// arp is the ARP table of this host, as /proc/net/arp writes it, and sys the root of sysfs.
	arp string
	sys string
	// vendorFiles are the OUI files that name the makers of MAC addresses, the first one present winning.
	vendorFiles []string
	// leaseFiles are the DHCP lease databases the ARP audits look for when global.dhcp names none.
	leaseFiles []config.DHCP
}

// Specs returns the network functions.
func Specs() []*action.Spec {
	return (&functions{
		connect: snmpclient.Open, probe: reach.Probe, sip: sipclient.Options, arp: "/proc/net/arp",
		vendorFiles: DefaultVendorFiles(), own: ownInterfaces, now: time.Now, wait: sleep.For, sys: "/sys",
		listen: listenLAN, knock: (&knocker{send: sendByte, run: readNeighbors, wait: sleep.For, now: time.Now}).knock,
		dhcp: dhcpprobe.Discover, dns: (&dnsSweeper{wait: sleep.For, settle: dnsSettle, port: dnsPort}).ask,
		poison: realAsker(sleep.For).ask, ipv6: dhcpprobe.Solicit,
		hostKey: sshclient.ReadHostKey, certificate: web.ReadCertificate, redirects: redirectsToHTTPS,
		leaseFiles: leases.DefaultFiles(),
	}).specs()
}

func (f *functions) specs() []*action.Spec {
	return append([]*action.Spec{
		f.fleetSpec(),
		f.checkSpec(),
		f.clockSpec(),
		f.timeSyncSpec(),
		f.backupSpec(),
		f.locateSpec(),
		f.arpLearnSpec(),
		f.resolveSpec(),
		f.wakeSpec(),
		f.arpAuditSpec(),
		f.loopAuditSpec(),
		f.arpWatchSpec(),
		f.poisonAuditSpec(),
		f.rogueAuditSpec(),
		f.managementAuditSpec(),
		f.uniFiAuditSpec(),
		f.hardeningAuditSpec(),
		f.canaryAuditSpec(),
		f.containSpec(),
		f.inventorySpec(),
		discoverySpec(),
		f.sadpSpec(),
		f.sweepSpec(),
		f.walkSpec(),
		f.snmprecSpec(),
		f.sanitizeSpec(),
	}, f.gapSpecs()...)
}

// spec describes a network function. Every one reads devices and changes none, unless it sets a higher level:
// backup takes backups and time-sync sets clocks. Files go to the backups directory, never replacing one, but
// the LAN audits, which keep their own state in the state directory.
func spec(name, summary string, run func(context.Context, *action.Request) error, params ...action.Param) *action.Spec {
	return &action.Spec{
		Run: run, Kind: config.KindNetwork, Name: name, Summary: summary, Families: nil, Params: params,
		Change: nil, Level: config.LevelRead,
	}
}

func param(name string, kind action.ParamType, required bool, description string) action.Param {
	return action.Param{Name: name, Description: description, Type: kind, Required: required}
}

// statusSteps is how many progress messages a function that asks many addresses or devices sends.
const statusSteps = 20

// forEach calls visit for each index below count from up to workers goroutines, and starts none after ctx ends.
func forEach(ctx context.Context, count, workers int, visit func(index int)) {
	jobs := make(chan int)

	var group sync.WaitGroup

	for range min(workers, count) {
		group.Go(func() {
			for index := range jobs {
				// This index may have been waiting for a worker since before ctx ended.
				if ctx.Err() == nil {
					visit(index)
				}
			}
		})
	}

	for index := range count {
		if ctx.Err() != nil {
			break
		}

		jobs <- index
	}

	close(jobs)
	group.Wait()
}

const paramParallel = "parallel"

// parallel is the parallel parameter of a function that acts on several devices: how many it takes at once
// unless asked, and at most.
type parallel struct{ fallback, most int }

// param declares the parameter; subject is what is taken at once, such as "Devices asked".
func (p parallel) param(subject string) action.Param {
	return param(paramParallel, action.Integer, false,
		fmt.Sprintf("%s at once (default %d, at most %d).", subject, p.fallback, p.most))
}

// workers reads the parameter.
func (p parallel) workers(req *action.Request) (int, error) {
	return bounded(req, paramParallel, p.fallback, p.most)
}

// bounded returns the integer parameter name, fallback when absent, refusing values outside 1..high.
func bounded(req *action.Request, name string, fallback, high int) (int, error) {
	if !req.Args.Has(name) {
		return fallback, nil
	}

	value := req.Args.Int(name)
	if value < 1 || value > high {
		return 0, fmt.Errorf("%w: %s must be between 1 and %d", action.ErrArguments, name, high)
	}

	return value, nil
}
