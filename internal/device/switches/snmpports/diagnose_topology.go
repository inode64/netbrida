package snmpports

import (
	"cmp"
	"context"
	"fmt"
	"maps"
	"net"
	"slices"
	"strconv"
	"strings"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/transport/snmpclient"
)

const (
	dot1qFdbPort      = ".1.3.6.1.2.1.17.7.1.2.2.1.2"
	dot1dFdbPort      = ".1.3.6.1.2.1.17.4.3.1.2"
	lldpLocalID       = ".1.0.8802.1.1.2.1.3.7.1.3"
	lldpRemotePort    = ".1.0.8802.1.1.2.1.4.1.1.7"
	lldpRemoteName    = ".1.0.8802.1.1.2.1.4.1.1.9"
	lldpRemoteChassis = ".1.0.8802.1.1.2.1.4.1.1.5"
)

func diagnoseBridgePorts(ctx context.Context, client snmpclient.Agent, selected port) ([]string, error) {
	bases, err := walk(ctx, client, dot1dBasePortIfIndex)
	if err != nil {
		return nil, err
	}

	var found []string

	for index, variable := range bases[0] {
		if variable.Value == strconv.Itoa(selected.index) {
			found = append(found, index)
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
		entries, walkErr := walk(ctx, client, root)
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

func diagnosticMAC(index string) (string, string) {
	const octets = 6

	parts := strings.Split(index, ".")
	if len(parts) != octets && len(parts) != octets+1 {
		return "", ""
	}

	address := make(net.HardwareAddr, octets)
	for position, part := range parts[len(parts)-octets:] {
		value, err := strconv.ParseUint(part, 10, 8)
		if err != nil {
			return "", ""
		}

		address[position] = byte(value)
	}

	return address.String(), strings.Join(parts[:len(parts)-octets], ".")
}

func diagnoseLLDP(ctx context.Context, req *action.Request, client snmpclient.Agent, selected port, list []port) error {
	values, err := walk(ctx, client, lldpLocalID, lldpRemoteName, lldpRemotePort, lldpRemoteChassis)
	if err != nil {
		return err
	}

	local, err := diagnoseBridgePorts(ctx, client, selected)
	if err != nil {
		return err
	}
	// An explicit local ID takes precedence over a bridge number when firmware uses another numbering.
	for index, variable := range values[0] {
		label := variable.Display()
		if label != "" && onlyEnding(list, label) == selected.name {
			local = []string{index}

			break
		}
	}

	if len(local) == 0 {
		return errNotReported
	}

	keys := map[string]bool{}

	for _, column := range values[1:] {
		for key := range column {
			keys[key] = true
		}
	}

	count := 0

	for _, index := range slices.Sorted(maps.Keys(keys)) {
		parts := strings.Split(index, ".")

		const indexParts = 3
		if len(parts) != indexParts || !slices.Contains(local, parts[1]) {
			continue
		}

		req.Printf(
			"LLDP: system=%s port=%s chassis=%s",
			valueOr(values[1][index].Display()),
			valueOr(values[2][index].Display()),
			valueOr(values[3][index].Display()),
		)

		count++
	}

	if count == 0 {
		req.Printf("LLDP: no neighbor reported (absent, disabled or unsupported)")
	}

	return nil
}

func diagnosePoE(ctx context.Context, req *action.Request, client snmpclient.Agent, selected port, list []port) error {
	standard, err := walk(ctx, client, pethAdmin, pethDetection, pethClass, dlinkPortPower)
	if err != nil {
		return err
	}

	vendor, err := walk(ctx, client, tplinkPortStatus, tplinkPortPower, tplinkPortClass, tplinkPowerStatus)
	if err != nil {
		return err
	}

	supplies := standardSupplies(standard)
	tplinkSupplies(supplies, vendor)

	found := false

	for _, key := range slices.SortedFunc(maps.Keys(supplies), func(left, right [2]int) int {
		return cmp.Or(cmp.Compare(left[0], right[0]), cmp.Compare(left[1], right[1]))
	}) {
		item := supplies[key]
		if named(list, item.group, item.port) != selected.name {
			continue
		}

		req.Printf("PoE: %s status=%s class=%s watts=%s", item.admin, item.status, item.class, item.watts)

		found = true
	}

	if !found {
		return errNotReported
	}

	budget, err := walk(ctx, client, pethPower, pethOperStatus, pethConsumption, tplinkGlobal)
	if err != nil {
		return err
	}

	for _, line := range budgetLines(budget) {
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
	optics := map[int]optic{}
	for _, source := range sources() {
		err := read(ctx, client, source, optics)
		if err != nil {
			return err
		}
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

		values := optics[index]
		req.Printf(
			"optics: temperature=%s voltage=%s bias=%s TX=%s RX=%s",
			format(values[0], 1, " C"),
			format(values[1], voltDecimals, " V"),
			format(values[2], 1, " mA"),
			format(values[3], 1, " dBm"),
			format(values[4], 1, " dBm"),
		)

		return nil
	}

	return fmt.Errorf("%w (no module, no DOM/DDM, or unsupported MIB)", errNotReported)
}
