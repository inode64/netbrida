package network

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strconv"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/canary"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/uniform"
)

// kindCanary is a host that connected to a port of the canary.
const kindCanary = "canary"

var errCanary = errors.New("the monitor does not listen on its canary")

func (f *functions) canaryAuditSpec() *action.Spec {
	return spec("canary-audit", "Report, read only, who connected to the canary of netbrida monitor: the TCP "+
		"ports of this host global.monitor.canary lists, which nothing serves and the monitor listens on while "+
		"it runs, counting each connection and closing it without reading a byte. A source that connected "+
		"within recent is an alert (canary): a host that scans the network, a worm, or one looking for a "+
		"service that is not there. It comes with its MAC address, from the ARP table of this host or else "+
		"the one arp-audit recorded, and the switch port arp-audit learned it on; a source beyond a router "+
		"has neither. The hosts of global.lan.scanners are left out, with a note. It fails when the monitor "+
		"could not listen, and notes when nothing listens.",
		f.canaryAudit,
		append([]action.Param{
			param(paramRecent, action.String, false, "How long a connection stays reported (default 1h, 1m to "+
				"168h)."),
		}, reportParams()...)...,
	)
}

// canaryReport is the JSON object of canary-audit.
type canaryReport struct {
	canarySeen
	lanReport
}

// canarySeen is what the canary took: where the monitor listens and the connections within recent.
type canarySeen struct {
	Listening []string     `json:"listening"`
	Hits      []canary.Hit `json:"hits"`
}

func (f *functions) canaryAudit(ctx context.Context, req *action.Request) error {
	recent, err := duration(req, paramRecent, defaultRecent, leastRecent, mostRecent)
	if err != nil {
		return err
	}

	state, err := canary.Load(req.State())
	if err != nil {
		return fmt.Errorf("canary-audit: %w", err)
	}

	// Without ports the monitor does not listen, whatever an earlier configuration left in the state.
	wanted := len(req.Config.Global.Monitor.Canary.Ports) > 0
	if wanted && state.Error != "" {
		return fmt.Errorf("%w: %s", errCanary, state.Error)
	}

	scanners, err := req.Config.Global.LAN.AllowedScanners()
	if err != nil {
		return fmt.Errorf("canary-audit: %w", err)
	}

	notes := &noter{req: req, notes: []string{}}

	switch {
	case !wanted:
		notes.notef("global.monitor.canary lists no port: nothing listens")
	case len(state.Listening) == 0:
		notes.notef("nothing listens: netbrida monitor listens on the ports of global.monitor.canary while it runs")
	default:
		notes.notef("the monitor listened on %s at %s", listed(state.Listening), uniform.LocalTime(state.Updated))
	}

	now := f.now()
	if !state.MissedAt.IsZero() && now.Sub(state.MissedAt) <= recent {
		notes.notef("connections were left out at %s: more sources connected between two cycles than the canary "+
			"keeps", uniform.LocalTime(state.MissedAt))
	}

	hits := slices.DeleteFunc(slices.Clone(state.Hits), func(hit canary.Hit) bool { return now.Sub(hit.Last) > recent })

	sources, err := f.canarySources(req, hits)
	if err != nil {
		return err
	}

	found := canaryFindings(hits, sources, &scanners, notes)
	report := &canaryReport{Listening: state.Listening, Hits: hits, lanReport: f.settle("canary-audit", found, nil)}

	return report.finish(ctx, req, report, notes, nil, canary.File)
}

// canarySource is what this host knows of an address: its MAC address and the switch port it hangs on.
type canarySource struct {
	mac, where string
}

// canarySources tells the MAC address of the source of each hit, from the ARP table of this host and else the
// newest one arp-audit recorded, and where arp-audit last learned that MAC address.
func (f *functions) canarySources(req *action.Request, hits []canary.Hit) (map[string]canarySource, error) {
	lan, err := loadState(req.State())
	if err != nil {
		return nil, err
	}

	entries, err := neighbours(f.arp)
	if err != nil {
		return nil, err
	}

	macs := map[netip.Addr]string{}
	seen := map[netip.Addr]time.Time{}

	for _, known := range lan.Pairs {
		addr, parseErr := netip.ParseAddr(known.IP)
		// A link-local source comes with its interface, which arp-audit records apart from the address.
		addr = onLink(addr, known.Interface)

		if parseErr == nil && !known.LastSeen.Before(seen[addr]) {
			seen[addr], macs[addr] = known.LastSeen, known.MAC
		}
	}

	for _, entry := range entries {
		macs[entry.ip] = entry.mac
	}

	sources := map[string]canarySource{}

	for _, hit := range hits {
		addr, parseErr := netip.ParseAddr(hit.Source)
		if mac := macs[addr]; parseErr == nil && mac != "" {
			sources[hit.Source] = canarySource{mac: mac, where: lan.placeOf(mac)}
		}
	}

	return sources, nil
}

// canaryFindings is one alert for each source that connected, whatever ports it tried, but the scanners the
// configuration allows.
func canaryFindings(
	hits []canary.Hit, sources map[string]canarySource, scanners *config.Allowed, notes *noter,
) []finding {
	found := []finding{}
	order := []string{}
	bySource := map[string][]canary.Hit{}

	for _, hit := range hits {
		if _, known := bySource[hit.Source]; !known {
			order = append(order, hit.Source)
		}

		bySource[hit.Source] = append(bySource[hit.Source], hit)
	}

	var allowed []string

	for _, source := range order {
		known := sources[source]

		addr, err := netip.ParseAddr(source)
		if err == nil && scanners.Allows(addr, known.mac) {
			allowed = append(allowed, source)

			continue
		}

		first, detail := canaryDetail(bySource[source])
		found = append(found, finding{
			At: first, Severity: severityAlert, Kind: kindCanary, IP: source, MAC: known.mac, Previous: "",
			Interface: "", Where: known.where, Detail: detail,
		})
	}

	if len(allowed) > 0 {
		notes.notef("connections of %s left out: global.lan.scanners allows them", listed(allowed))
	}

	return found
}

// canaryDetail tells the ports a source connected to, how many times and until when, and when it started.
func canaryDetail(hits []canary.Hit) (time.Time, string) {
	if len(hits) == 0 {
		return time.Time{}, ""
	}

	first, last := hits[0].First, hits[0].Last
	count := 0
	ports := make([]int, 0, len(hits))

	for _, hit := range hits {
		if hit.First.Before(first) {
			first = hit.First
		}

		if hit.Last.After(last) {
			last = hit.Last
		}

		count += hit.Count
		ports = append(ports, hit.Port)
	}

	slices.Sort(ports)

	names := make([]string, 0, len(ports))
	for _, port := range slices.Compact(ports) {
		names = append(names, "tcp/"+strconv.Itoa(port))
	}

	times := "once"
	if count > 1 {
		times = strconv.Itoa(count) + " times until " + uniform.LocalTime(last)
	}

	return first, "connected to " + listed(names) + " of " + hits[0].Local + ", " + times + ", where nothing " +
		"serves: a scan, a worm or a host looking for a service that is not there"
}
