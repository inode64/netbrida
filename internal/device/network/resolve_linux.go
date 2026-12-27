package network

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/netip"
	"os/exec"
	"slices"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/leases"
)

const (
	linuxNeighbor         = "linux-neighbor"
	linuxNeighCommand     = "neigh"
	linuxAddress          = "linux-address"
	resolveCommandTimeout = 3 * time.Second
	maxResolveRoutes      = 32
)

// linuxNeighborRow follows iproute2's JSON names.
type linuxNeighborRow struct {
	IP        string   `json:"dst"`
	MAC       string   `json:"lladdr"`
	Interface string   `json:"dev"`
	State     []string `json:"state"`
}

type linuxAddressRow struct {
	Interface string `json:"ifname"`
	MAC       string `json:"address"`
	Addresses []struct {
		IP string `json:"local"`
	} `json:"addr_info"`
}

type resolveRoute struct {
	IP        string `json:"ip"`
	Interface string `json:"interface"`
	Gateway   string `json:"gateway,omitempty"`
	Source    string `json:"source,omitempty"`
	Type      string `json:"type,omitempty"`
}

type ipRouteRow struct {
	Interface string `json:"dev"`
	Gateway   string `json:"gateway"`
	Source    string `json:"prefsrc"`
	Type      string `json:"type"`
}

type addressOutput struct{ Buffer bytes.Buffer }

func (b *addressOutput) Write(data []byte) (int, error) {
	if b.Buffer.Len()+len(data) > stateLimit {
		return 0, fmt.Errorf("%w: ip output exceeds %d bytes", errState, stateLimit)
	}

	return b.Buffer.Write(data) //nolint:wrapcheck // bytes.Buffer.Write never returns an error.
}

func runIP(ctx context.Context, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, resolveCommandTimeout)
	defer cancel()

	// A warning of ip, such as that of an interrupted dump, is no part of its JSON.
	var output, problems addressOutput

	// Arguments are fixed read commands and validated IP literals; no shell is involved.
	command := exec.CommandContext(ctx, "ip", append([]string{"-j"}, args...)...) //nolint:gosec // See above.
	command.Stdout = &output
	command.Stderr = &problems

	command.WaitDelay = resolveCommandTimeout

	err := command.Run()
	if err != nil {
		return nil, fmt.Errorf(
			"read Linux %s: %w %s",
			strings.Join(args, " "),
			err,
			bytes.TrimSpace(problems.Buffer.Bytes()),
		)
	}

	return output.Buffer.Bytes(), nil
}

func (r *resolveFunctions) linuxAddresses(ctx context.Context, now time.Time, notes *noter) []resolvedAddress {
	entries := []resolvedAddress{}

	for _, command := range []string{linuxNeighCommand, "address"} {
		data, err := r.run(ctx, command, "show")
		if err != nil {
			notes.notef("Linux %s unavailable: %v", command, err)

			continue
		}

		found, err := parseLinuxAddresses(data, command)
		if err != nil {
			notes.notef("Linux %s: %v", command, err)

			continue
		}

		for i := range found {
			found[i].LastSeen = now
		}

		entries = append(entries, found...)
	}

	return entries
}

func parseLinuxAddresses(data []byte, command string) ([]resolvedAddress, error) {
	if command == linuxNeighCommand {
		return parseLinuxNeighbors(data)
	}

	entries := []resolvedAddress{}

	var rows []linuxAddressRow

	err := json.Unmarshal(data, &rows)
	if err != nil {
		return nil, fmt.Errorf("decode addresses: %w", err)
	}

	for _, row := range rows {
		for _, addr := range row.Addresses {
			entry := linuxAssociation(addr.IP, row.MAC, row.Interface, linuxAddress, "local-address")
			if entry.IP != "" && entry.MAC != "" {
				entries = append(entries, entry)
			}
		}
	}

	return entries, nil
}

func parseLinuxNeighbors(data []byte) ([]resolvedAddress, error) {
	rows, err := decodeNeighbors(data)
	if err != nil {
		return nil, err
	}

	entries := make([]resolvedAddress, 0, len(rows))
	for _, row := range rows {
		if slices.Contains(row.State, "FAILED") || slices.Contains(row.State, "INCOMPLETE") {
			continue
		}

		entry := linuxAssociation(row.IP, row.MAC, row.Interface, linuxNeighbor, strings.Join(row.State, ","))
		if entry.IP != "" && entry.MAC != "" {
			entries = append(entries, entry)
		}
	}

	return entries, nil
}

// decodeNeighbors reads the JSON of ip -j neigh show.
func decodeNeighbors(data []byte) ([]linuxNeighborRow, error) {
	var rows []linuxNeighborRow

	err := json.Unmarshal(data, &rows)
	if err != nil {
		return nil, fmt.Errorf("decode neighbors: %w", err)
	}

	return rows, nil
}

func linuxAssociation(ip, mac, iface, source, status string) resolvedAddress {
	var entry resolvedAddress

	entry.IP, entry.MAC = leases.CanonicalPair(ip, mac)
	entry.Interface, entry.Source, entry.Status = iface, source, status

	return entry
}

func (r *resolveFunctions) routes(
	ctx context.Context, addr netip.Addr, matches []resolvedAddress, notes *noter,
) []resolveRoute {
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

		data, err := r.run(ctx, "route", "get", address)
		if err != nil {
			notes.notef("route to %s unavailable: %v", address, err)

			continue
		}

		var rows []ipRouteRow

		err = json.Unmarshal(data, &rows)
		if err != nil {
			notes.notef("route to %s: invalid Linux JSON", address)

			continue
		}

		for _, row := range rows {
			routes = append(routes, resolveRoute{
				IP: address, Interface: row.Interface, Gateway: row.Gateway, Source: row.Source, Type: row.Type,
			})
		}
	}

	return routes
}
