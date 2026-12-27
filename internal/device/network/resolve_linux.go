package network

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"syscall"
	"time"

	"github.com/vishvananda/netlink"

	"github.com/inode64/netbrida/internal/leases"
)

const (
	linuxNeighbor = "linux-neighbor"

	linuxAddress        = "linux-address"
	resolveQueryTimeout = 3 * time.Second
	maxResolveRoutes    = 32
)

type resolveRoute struct {
	IP        string `json:"ip"`
	Interface string `json:"interface"`
	Gateway   string `json:"gateway,omitempty"`
	Source    string `json:"source,omitempty"`
	Type      string `json:"type,omitempty"`
}

// Each lookup owns its socket and interface snapshot. The monitor can run several lookups concurrently.
type linuxReader struct {
	links     map[int]net.Interface
	neighbors func(int, int) ([]netlink.Neigh, error)
	addresses func(netlink.Link, int) ([]netlink.Addr, error)
	route     func(net.IP) ([]netlink.Route, error)
	close     func()
	timeout   func(time.Duration) error
}

func openLinux(ctx context.Context) (*linuxReader, error) {
	err := ctx.Err()
	if err != nil {
		return nil, fmt.Errorf("open route socket: %w", err)
	}

	handle, err := netlink.NewHandle(syscall.NETLINK_ROUTE)
	if err != nil {
		return nil, fmt.Errorf("open route socket: %w", err)
	}

	links, err := net.Interfaces()
	if err != nil {
		handle.Close()

		return nil, fmt.Errorf("list interfaces: %w", err)
	}

	byIndex := make(map[int]net.Interface, len(links))
	for _, link := range links {
		byIndex[link.Index] = link
	}

	return &linuxReader{
		links:     byIndex,
		neighbors: handle.NeighList,
		addresses: handle.AddrList,
		route:     handle.RouteGet,
		close:     handle.Close,
		timeout:   handle.SetSocketTimeout,
	}, nil
}

func (r *linuxReader) prepare(ctx context.Context) error {
	err := ctx.Err()
	if err != nil {
		return fmt.Errorf("read routing table: %w", err)
	}

	limit := resolveQueryTimeout
	if end, ok := ctx.Deadline(); ok {
		limit = min(limit, time.Until(end))
	}

	if limit <= 0 {
		return fmt.Errorf("read routing table: %w", context.DeadlineExceeded)
	}

	err = r.timeout(limit)
	if err != nil {
		return fmt.Errorf("set route socket timeout: %w", err)
	}

	return nil
}

// Bound the number of records before allocating the associations for a report.
const maxLinuxRows = stateLimit / 256

func readNeighbors(ctx context.Context) ([]netlink.Neigh, error) {
	reader, err := openLinux(ctx)
	if err != nil {
		return nil, err
	}
	defer reader.close()

	return reader.readNeighbors(ctx)
}

func (r *linuxReader) readNeighbors(ctx context.Context) ([]netlink.Neigh, error) {
	err := r.prepare(ctx)
	if err != nil {
		return nil, err
	}

	rows, err := r.neighbors(0, netlink.FAMILY_ALL)

	err = errors.Join(err, ctx.Err())
	if err != nil {
		return nil, fmt.Errorf("read neighbors: %w", err)
	}

	if len(rows) > maxLinuxRows {
		return nil, fmt.Errorf("%w: too many neighbors", errState)
	}

	return rows, nil
}

func neighborState(state int) string {
	var names []string

	for _, flag := range []struct {
		name string
		bit  int
	}{
		{bit: netlink.NUD_INCOMPLETE, name: "INCOMPLETE"},
		{bit: netlink.NUD_REACHABLE, name: "REACHABLE"},
		{bit: netlink.NUD_STALE, name: "STALE"},
		{bit: netlink.NUD_DELAY, name: "DELAY"},
		{bit: netlink.NUD_PROBE, name: "PROBE"},
		{bit: netlink.NUD_FAILED, name: "FAILED"},
		{bit: netlink.NUD_NOARP, name: "NOARP"},
		{bit: netlink.NUD_PERMANENT, name: "PERMANENT"},
	} {
		if state&flag.bit != 0 {
			names = append(names, flag.name)
		}
	}

	return strings.Join(names, ",")
}

func (r *linuxReader) linuxAddresses(ctx context.Context, now time.Time, notes *noter) []resolvedAddress {
	entries := []resolvedAddress{}
	add := func(address net.IP, mac net.HardwareAddr, index int, source, status string) {
		link, ok := r.links[index]
		if !ok {
			notes.notef("Linux interface %d disappeared", index)

			return
		}

		entry := linuxAssociation(address.String(), mac.String(), link.Name, source, status)
		if entry.IP != "" && entry.MAC != "" {
			entry.LastSeen = now
			entries = append(entries, entry)
		}
	}

	neighbors, err := r.readNeighbors(ctx)
	if err != nil {
		notes.notef("Linux neighbors unavailable: %v", err)
	}

	for _, row := range neighbors {
		if row.State&(netlink.NUD_FAILED|netlink.NUD_INCOMPLETE|netlink.NUD_NOARP) == 0 && row.IP != nil {
			add(row.IP, row.HardwareAddr, row.LinkIndex, linuxNeighbor, neighborState(row.State))
		}
	}

	local, err := r.localAddresses(ctx)
	if err != nil {
		notes.notef("Linux addresses unavailable: %v", err)
	}

	for _, row := range local {
		if row.IPNet != nil {
			add(row.IP, r.links[row.LinkIndex].HardwareAddr, row.LinkIndex, linuxAddress, "local-address")
		}
	}

	return entries
}

func (r *linuxReader) localAddresses(ctx context.Context) ([]netlink.Addr, error) {
	err := r.prepare(ctx)
	if err != nil {
		return nil, err
	}

	rows, err := r.addresses(nil, netlink.FAMILY_ALL)

	err = errors.Join(err, ctx.Err())
	if err != nil {
		return nil, fmt.Errorf("list addresses: %w", err)
	}

	if len(rows) > maxLinuxRows {
		return nil, fmt.Errorf("%w: too many addresses", errState)
	}

	return rows, nil
}

func routeAddress(ip net.IP) string {
	if len(ip) == 0 {
		return ""
	}

	return ip.String()
}

func (r *linuxReader) routeTo(ctx context.Context, address string) ([]resolveRoute, error) {
	err := r.prepare(ctx)
	if err != nil {
		return nil, err
	}

	ip := net.ParseIP(address)
	if ip == nil {
		return nil, fmt.Errorf("%w: invalid route destination", errState)
	}

	rows, err := r.route(ip)

	err = errors.Join(err, ctx.Err())
	if err != nil {
		return nil, fmt.Errorf("query route: %w", err)
	}

	if len(rows) > maxLinuxRows {
		return nil, fmt.Errorf("%w: too many routes", errState)
	}

	out := make([]resolveRoute, 0, len(rows))
	for _, row := range rows {
		link, ok := r.links[row.LinkIndex]
		if !ok && row.LinkIndex != 0 {
			return nil, fmt.Errorf("%w: interface %d disappeared", errState, row.LinkIndex)
		}

		types := map[int]string{
			syscall.RTN_LOCAL:       "local",
			syscall.RTN_BROADCAST:   "broadcast",
			syscall.RTN_MULTICAST:   "multicast",
			syscall.RTN_UNREACHABLE: "unreachable",
			syscall.RTN_PROHIBIT:    "prohibit",
			syscall.RTN_BLACKHOLE:   "blackhole",
		}
		out = append(
			out,
			resolveRoute{
				IP:        address,
				Interface: link.Name,
				Gateway:   routeAddress(row.Gw),
				Source:    routeAddress(row.Src),
				Type:      types[row.Type],
			},
		)
	}

	return out, nil
}

func linuxAssociation(ip, mac, iface, source, status string) resolvedAddress {
	var entry resolvedAddress

	entry.IP, entry.MAC = leases.CanonicalPair(ip, mac)
	entry.Interface, entry.Source, entry.Status = iface, source, status

	return entry
}

func (r *linuxReader) routes(
	ctx context.Context, addr netip.Addr, matches []resolvedAddress, notes *noter,
) []resolveRoute {
	if r == nil {
		return []resolveRoute{}
	}

	addresses := []string{}
	if addr.IsValid() {
		addresses = append(addresses, addr.String())
	} else {
		for _, entry := range matches {
			addresses = append(addresses, entry.IP)
		}
	}

	slices.Sort(addresses)

	addresses = slices.Compact(addresses)
	if len(addresses) > maxResolveRoutes {
		notes.notef("route lookup limited to %d matching addresses", maxResolveRoutes)
		addresses = addresses[:maxResolveRoutes]
	}

	routes := make([]resolveRoute, 0, len(addresses))
	for _, address := range addresses {
		if ctx.Err() != nil {
			break
		}

		found, err := r.routeTo(ctx, address)
		if err != nil {
			notes.notef("route to %s unavailable: %v", address, err)

			continue
		}

		routes = append(routes, found...)
	}

	return routes
}
