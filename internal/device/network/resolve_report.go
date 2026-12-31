package network

import (
	"cmp"
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/hostlookup"
	"github.com/inode64/netbrida/internal/leases"
)

type resolvedAddress struct {
	addressMatch

	LastSeen   time.Time `json:"last_seen,omitzero"`
	ObservedAt time.Time `json:"observed_at,omitzero"`
	Started    time.Time `json:"started,omitzero"`
	Expires    time.Time `json:"expires,omitzero"`
	Status     string    `json:"status"`
	Hostname   string    `json:"hostname,omitempty"`
	Database   string    `json:"database,omitempty"`
	Historical bool      `json:"historical"`
	Latest     bool      `json:"latest"`
}

type resolveReport struct {
	DNSResponses []hostlookup.DNSResponse `json:"dns_responses"`
	DNS          map[string][]string      `json:"dns"`
	Matches      []resolvedAddress        `json:"matches"`
	Routes       []resolveRoute           `json:"routes"`
	DHCP         []leases.Source          `json:"dhcp"`
	Notes        []string                 `json:"notes"`
}

func (r *resolveFunctions) completeLookup(
	ctx context.Context, req *action.Request, base addressReport, settings config.DHCP, query resolveQuery,
) error {
	now := r.now().UTC()
	notes := &noter{req: req, notes: base.Notes}
	reader, err := r.open(ctx)

	var entries []resolvedAddress

	if err != nil {
		notes.notef("Linux network unavailable: %v", err)
	} else {
		defer reader.close()

		entries = reader.linuxAddresses(ctx, now, notes)
	}

	for _, neighbor := range base.local {
		entries = append(entries, resolvedCache(addressMatch{
			IP: neighbor.ip.String(), MAC: neighbor.mac, Source: localARPSource, Interface: neighbor.device,
		}, now))
	}

	assignments, sources := readDHCP(settings, r.leaseFiles, now, notes)

	entries = append(entries, assignments...)
	markObservations(entries, now)

	if ctx.Err() != nil {
		return fmt.Errorf("resolve: %w", ctx.Err())
	}

	entries = addAddressHistory(req.State(), entries, settings, notes)
	// Device names can equal local source labels. Persist only the actual local observations above.
	for _, match := range base.Matches {
		entries = append(entries, resolvedCache(match, now))
	}

	entries = resolveDNS(ctx, req, entries, &query, notes)
	matches := filterResolved(entries, query)
	markLatest(matches, query.mac == "")

	routes := reader.routes(ctx, query.addr, matches, notes)

	if ctx.Err() != nil {
		return fmt.Errorf("resolve: %w", ctx.Err())
	}

	if len(matches) == 0 {
		notes.notef("no matching association in the available neighbor tables, DHCP leases or saved history")
	}

	return printResolved(req, resolveReport{
		Matches:      matches,
		Routes:       routes,
		DHCP:         sources,
		DNS:          matchingDNS(matches, query.ptr),
		DNSResponses: query.responses,
		Notes:        notes.notes,
	})
}

func resolvedCache(match addressMatch, now time.Time) resolvedAddress {
	var entry resolvedAddress

	entry.addressMatch, entry.Status, entry.LastSeen, entry.ObservedAt = match, "neighbor-cache", now, now

	return entry
}

func filterResolved(entries []resolvedAddress, query resolveQuery) []resolvedAddress {
	matches := []resolvedAddress{}

	for _, entry := range entries {
		if query.matches(entry) {
			matches = append(matches, entry)
		}
	}

	slices.SortFunc(matches, func(a, b resolvedAddress) int {
		return cmp.Or(b.LastSeen.Compare(a.LastSeen), compareAddresses(a.addressMatch, b.addressMatch),
			strings.Compare(a.Database, b.Database), strings.Compare(a.Status, b.Status),
			strings.Compare(a.Hostname, b.Hostname))
	})

	return slices.Compact(matches)
}

// A timestamp means an observed cache association or a DHCP transaction, never proof of live connectivity.
// Ties remain visible: choosing one of two equally recent MACs would hide a conflict.
func markLatest(entries []resolvedAddress, byIP bool) {
	latest := map[string]time.Time{}

	for _, entry := range entries {
		key := latestAddressKey(entry, byIP)
		if entry.LastSeen.After(latest[key]) {
			latest[key] = entry.LastSeen
		}
	}

	for i := range entries {
		entries[i].Latest = !entries[i].LastSeen.IsZero() &&
			entries[i].LastSeen.Equal(latest[latestAddressKey(entries[i], byIP)])
	}
}

func latestAddressKey(entry resolvedAddress, byIP bool) string {
	if byIP {
		return entry.IP
	}

	return entry.MAC
}

func printResolved(req *action.Request, report resolveReport) error {
	if req.Args.Bool(paramJSON) {
		return uniform.PrintJSON(req, report)
	}

	for _, source := range report.DHCP {
		req.Printf("DHCP %s: %s (%d lease associations)", source.Type, source.DB, source.Leases)
	}

	for _, route := range report.Routes {
		req.Printf("Route %s: interface=%s gateway=%s source=%s type=%s",
			route.IP, route.Interface, route.Gateway, route.Source, route.Type)
	}

	for _, response := range report.DNSResponses {
		req.Printf("DNS %s %s: server=%s source=%s answers=%s error=%s", response.Type, response.Query,
			response.Server, response.Source, strings.Join(response.Answers, ", "), response.Error)
	}

	rows := [][]string{
		{"IP", headMAC, "SOURCE", headInterface, headState, "HOSTNAME", "DNS PTR", "LAST SEEN (UTC)", "EXPIRES (UTC)"},
	}

	for _, entry := range report.Matches {
		status := entry.Status
		if entry.Historical {
			status += " (history)"
		}

		if entry.Latest {
			status += " (latest)"
		}

		rows = append(rows, []string{
			entry.IP,
			entry.MAC,
			entry.Source,
			entry.Interface,
			status,
			entry.Hostname,
			strings.Join(report.DNS[entry.IP], ", "),
			addressTime(entry.LastSeen),
			addressTime(entry.Expires),
		})
	}

	return printReport(req, report, rows)
}

func addressTime(at time.Time) string {
	if at.IsZero() {
		return noValue
	}

	return at.UTC().Format(time.RFC3339)
}

func matchingDNS(matches []resolvedAddress, ptr map[string][]string) map[string][]string {
	dns := map[string][]string{}

	for _, entry := range matches {
		if len(ptr[entry.IP]) > 0 {
			dns[entry.IP] = ptr[entry.IP]
		}
	}

	return dns
}

func markObservations(entries []resolvedAddress, now time.Time) {
	for i := range entries {
		entries[i].ObservedAt = now
		entries[i].Historical = strings.HasPrefix(entries[i].Status, "lease-") && entries[i].Status != leases.Active
	}
}
