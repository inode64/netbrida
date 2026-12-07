package network

import (
	"context"
	"maps"
	"net/netip"
	"slices"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/action"
)

// kindNamePoison is a host that answers LLMNR, NBT-NS or mDNS queries for names no host holds, as poisoners
// such as Responder do to draw the logins of the hosts that ask.
const kindNamePoison = "name-poison"

// defaultNameWait is how long poison-audit waits for answers, which come within a second.
const defaultNameWait = 2 * time.Second

func (f *functions) poisonAuditSpec() *action.Spec {
	return spec("poison-audit", "Look for hosts that answer LLMNR, NBT-NS or mDNS queries for names no host "+
		"holds, as poisoners such as Responder do to draw the logins of the hosts that ask, and report each as "+
		"an alert. From the first address of each interface it audits it asks a random name by LLMNR and mDNS, "+
		"to their multicast groups, and by NBT-NS, broadcast on its network, and reads the answers for "+
		"duration. It needs no privileges, but a firewall on this host must let the answers in: they come "+
		"from the address of the host that answers, not from the one asked. IPv4 only.",
		f.poisonAudit,
		slices.Concat([]action.Param{
			interfaceParam(),
			param(paramDuration, action.String, false, "How long to wait for answers (default 2s, 1s to 30s)."),
		}, reportParams())...,
	)
}

// poisonReport is the JSON object of poison-audit.
type poisonReport struct {
	Notes    []string          `json:"notes"`
	Findings []reportedFinding `json:"findings"`
	Alerts   int               `json:"alerts"`
	Warnings int               `json:"warnings"`
}

// nameHost is an address that answered on an interface.
type nameHost struct {
	addr  netip.Addr
	iface string
}

func (f *functions) poisonAudit(ctx context.Context, req *action.Request) error {
	scope, err := f.scope(req)
	if err != nil {
		return err
	}

	wait, err := duration(req, paramDuration, defaultNameWait, leastOffers, mostOffers)
	if err != nil {
		return err
	}

	sources, err := f.nameSources(scope)
	if err != nil {
		return err
	}

	probe, err := f.poison(ctx, sources, wait)
	if err != nil {
		return err
	}

	notes := &noter{req: req, notes: []string{}}

	for _, source := range sources {
		asked := "LLMNR and mDNS"
		if source.broadcast.IsValid() {
			asked = "LLMNR, NBT-NS and mDNS"
		}

		notes.notef("%s: names no host holds asked by %s from %s", source.iface, asked, source.addr)
	}

	for _, note := range probe.notes {
		notes.notef("%s", note)
	}

	found, err := f.poisoners(ctx, probe.answers, scope, notes)
	if err != nil {
		return err
	}

	report := &poisonReport{Notes: nil, Findings: nil, Alerts: 0, Warnings: 0}
	report.Findings, report.Alerts, report.Warnings = settled(found)
	report.Notes = notes.notes

	err = printPoisonReport(req, report)
	if err != nil {
		return err
	}

	return lanFindings(req, report.Alerts, report.Warnings)
}

// nameSources are the first address of each interface audited and the broadcast address of its network.
func (f *functions) nameSources(scope *lanScope) ([]nameSource, error) {
	owned, err := f.own()
	if err != nil {
		return nil, err
	}

	sources := make([]nameSource, 0, len(scope.interfaces))

	for _, local := range owned {
		if !scope.interfaces[local.name] || len(local.addrs) == 0 {
			continue
		}

		source := nameSource{iface: local.name, addr: local.addrs[0], broadcast: netip.Addr{}}

		for _, network := range local.nets {
			if network.Contains(source.addr) && network.Bits() < pointToPoint {
				source.broadcast = subnetBroadcast(network)
			}
		}

		sources = append(sources, source)
	}

	return sources, nil
}

// poisoners reports each address that answered, with the protocols it answered by and its MAC address.
func (f *functions) poisoners(
	ctx context.Context, answers []nameAnswer, scope *lanScope, notes *noter,
) ([]finding, error) {
	if len(answers) == 0 {
		return nil, nil
	}

	byHost := map[nameHost][]string{}

	var addrs []netip.Addr

	for _, answer := range answers {
		host := nameHost{iface: answer.iface, addr: answer.from}
		byHost[host] = append(byHost[host], answer.protocol)
		addrs = append(addrs, answer.from)
	}

	held, err := f.macsOf(ctx, addrs, scope, notes)
	if err != nil {
		return nil, err
	}

	now := f.now()
	found := make([]finding, 0, len(byHost))

	for _, host := range slices.SortedFunc(maps.Keys(byHost), func(left, right nameHost) int {
		return strings.Compare(left.iface, right.iface)
	}) {
		protocols := slices.Compact(slices.Sorted(slices.Values(byHost[host])))
		found = append(found, finding{
			At: now, Severity: severityAlert, Kind: kindNamePoison, IP: host.addr.String(), MAC: held[host.addr],
			Previous: "", Interface: host.iface, Where: "",
			Detail: "answers " + listed(protocols) + " queries for names no host holds",
		})
	}

	return found, nil
}

// macsOf gives the MAC address the ARP table holds for each address. Those on the networks audited that it
// lacks are asked by ARP first: an answer sent to a group leaves no entry.
func (f *functions) macsOf(
	ctx context.Context, addrs []netip.Addr, scope *lanScope, notes *noter,
) (map[netip.Addr]string, error) {
	held, err := heldMACs(f.arp)
	if err != nil {
		return nil, err
	}

	missing := slices.Compact(slices.SortedFunc(slices.Values(addrs), netip.Addr.Compare))
	missing = slices.DeleteFunc(missing, func(addr netip.Addr) bool { return held[addr] != "" || !scope.local(addr) })

	if len(missing) == 0 {
		return held, nil
	}

	err = f.knock(ctx, missing)
	if err != nil {
		notes.notef("asking by ARP who answered: %v", err)
	}

	return heldMACs(f.arp)
}

// heldMACs reads the MAC address of each address of the ARP table.
func heldMACs(path string) (map[netip.Addr]string, error) {
	entries, err := neighbours(path)
	if err != nil {
		return nil, err
	}

	held := make(map[netip.Addr]string, len(entries))
	for _, entry := range entries {
		held[entry.ip] = entry.mac
	}

	return held, nil
}

// listed joins words as a sentence does.
func listed(words []string) string {
	last := len(words) - 1
	if last < 1 {
		return strings.Join(words, "")
	}

	return strings.Join(words[:last], ", ") + " and " + words[last]
}

func printPoisonReport(req *action.Request, report *poisonReport) error {
	if req.Args.Bool(paramJSON) {
		return writeJSON(req, report)
	}

	err := printFindings(req, report.Findings)
	if err != nil {
		return err
	}

	req.Printf("%d alerts, %d warnings", report.Alerts, report.Warnings)

	return nil
}
