package snmpports

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/transport/snmpclient"
)

const (
	dot1qFdbPort    = ".1.3.6.1.2.1.17.7.1.2.2.1.2"
	dot1dFdbPort    = ".1.3.6.1.2.1.17.4.3.1.2"
	lldpLocalID     = ".1.0.8802.1.1.2.1.3.7.1.3"
	lldpRemoteEntry = ".1.0.8802.1.1.2.1.4.1.1"
)

func diagnoseBridgePorts(ctx context.Context, client snmpclient.Agent, selected port) ([]string, error) {
	bases, err := walk(ctx, client, dot1dBasePortIfIndex)
	if err != nil {
		return nil, err
	}

	var found []string

	for index, variable := range bases[0] {
		if variable.Value != strconv.Itoa(selected.index) {
			continue
		}

		found = append(found, index)

		// A TP-Link SG3428 numbers its bridge ports by their ifIndex, and its Q-BRIDGE table by the port alone.
		number, convErr := strconv.Atoi(index)
		shifted := strconv.Itoa(number - jetstreamBridgeIfIndex)

		if _, known := bases[0][shifted]; convErr == nil && number > jetstreamBridgeIfIndex && !known {
			found = append(found, shifted)
		}
	}

	if len(bases[0]) == 0 && selected.index > jetstreamBridgeIfIndex {
		found = append(found, strconv.Itoa(selected.index-jetstreamBridgeIfIndex))
	}

	return found, nil
}

func diagnoseMACs(ctx context.Context, req *action.Request, client snmpclient.Agent, selected port) error {
	bridgePorts, err := diagnoseBridgePorts(ctx, client, selected)
	if err != nil {
		return err
	}

	if len(bridgePorts) == 0 {
		return errNotReported
	}

	for _, root := range []string{dot1qFdbPort, dot1dFdbPort} {
		// Some agents give the table out of order now and then.
		entries, walkErr := walk(ctx, snmpclient.Refreshed(snmpclient.Unordered(client)), root)
		if walkErr != nil {
			return walkErr
		}

		if len(entries[0]) == 0 {
			continue
		}

		count := 0

		for _, index := range slices.SortedFunc(maps.Keys(entries[0]), snmpclient.CompareOIDs) {
			if !slices.Contains(bridgePorts, entries[0][index].Value) {
				continue
			}

			mac, database := diagnosticMAC(index)
			if mac == "" {
				continue
			}
			// A Q-BRIDGE filtering database may serve several VLANs; its ID is not a VLAN ID.
			req.Printf("MAC: %s FDB=%s", mac, valueOr(database))

			count++
		}

		req.Printf("MAC: %d learned entries reported on this port", count)

		return nil
	}

	return errNotReported
}

// Only Q-BRIDGE adds a prefix to the address, a single filtering database ID.
func diagnosticMAC(index string) (string, string) {
	mac, database := snmpclient.MACIndex(index)
	if strings.Contains(database, ".") {
		return "", ""
	}

	return mac, database
}

func diagnoseLLDP(ctx context.Context, req *action.Request, client snmpclient.Agent, selected port, list []port) error {
	values, err := walk(ctx, client, lldpLocalID)
	if err != nil {
		return err
	}

	remote, err := snmpclient.ReadTable(ctx, snmpclient.Unordered(client), lldpRemoteEntry)
	if err != nil {
		return err
	}

	local, err := lldpPortNumbers(ctx, client, selected, list, values[0])
	if err != nil {
		return err
	}

	if len(local) == 0 {
		return errNotReported
	}

	count := 0

	for _, index := range remote.Indexes("") {
		parts := strings.Split(index, ".")

		const indexParts = 3
		if len(parts) != indexParts || !slices.Contains(local, parts[1]) {
			continue
		}

		req.Printf(
			"LLDP: system=%s port=%s chassis=%s",
			valueOr(remote[index]["9"].Display()),
			valueOr(remote[index]["7"].Display()),
			valueOr(remote[index]["5"].Display()),
		)

		count++
	}

	if count == 0 {
		req.Printf("LLDP: no neighbor reported (absent, disabled or unsupported)")
	}

	return nil
}

func lldpPortNumbers(
	ctx context.Context,
	client snmpclient.Agent,
	selected port,
	list []port,
	ids table,
) ([]string, error) {
	mapped := map[string]string{}

	var matches []string

	for index, variable := range ids {
		label := variable.Display()
		if label == "" {
			continue
		}

		name := onlyEnding(list, label)

		mapped[index] = name
		if name == selected.name {
			matches = append(matches, index)
		}
	}
	// An explicit local ID takes precedence over bridge numbering, which may be different.
	if len(matches) > 0 {
		return matches, nil
	}

	fallback, err := diagnoseBridgePorts(ctx, client, selected)
	if err != nil {
		return nil, err
	}

	return slices.DeleteFunc(fallback, func(index string) bool {
		name := mapped[index]

		return name != "" && name != selected.name
	}), nil
}

func diagnosePoE(ctx context.Context, req *action.Request, client snmpclient.Agent, selected port, list []port) error {
	supplies, err := readSupplies(ctx, client)
	if err != nil {
		return err
	}

	found := false

	for _, item := range supplies {
		if named(list, item.group, item.port) != selected.name {
			continue
		}

		req.Printf("PoE: %s status=%s class=%s watts=%s", item.admin, item.status, item.class, item.watts)

		found = true
	}

	if !found {
		return errNotReported
	}

	budget, err := readBudget(ctx, client)
	if err != nil {
		return err
	}

	for _, line := range budget {
		req.Printf("%s", line)
	}

	return nil
}

func diagnoseOptics(
	ctx context.Context,
	req *action.Request,
	client snmpclient.Agent,
	selected port,
	list []port,
) error {
	optics, err := readOptics(ctx, client)
	if err != nil {
		return err
	}

	names, err := walk(ctx, client, tplinkDDMPort)
	if err != nil {
		return err
	}

	for _, index := range slices.Sorted(maps.Keys(optics)) {
		name := cmp.Or(names[0][strconv.Itoa(index)].Display(), named(list, 0, index))
		if name == "" || (name != selected.name && onlyEnding(list, name) != selected.name) {
			continue
		}

		values := optics[index].values()
		req.Printf(
			"optics: temperature=%s voltage=%s bias=%s TX=%s RX=%s",
			values[0],
			values[1],
			values[2],
			values[3],
			values[4],
		)

		return nil
	}

	return fmt.Errorf("%w (no module, no DOM/DDM, or unsupported MIB)", errNotReported)
}
