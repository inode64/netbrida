package snmpports

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/transport/snmpclient"
)

const (
	ifAdminStatus   = ".1.3.6.1.2.1.2.2.1.7"
	ifSpeed         = ".1.3.6.1.2.1.2.2.1.5"
	ifDiscontinuity = ".1.3.6.1.2.1.31.1.1.1.19"
	sysUpTime       = ".1.3.6.1.2.1.1.3.0"
	diagnoseName    = "diagnose-port"
)

var errNotReported = errors.New("not reported by the agent for this port")

func (f *functions) diagnoseSpec() *action.Spec {
	result := spec(diagnoseName, "Diagnose one Ethernet port by SNMP, read only: administrative and link state, "+
		"speed, error growth over an interval, VLANs, LLDP neighbors, learned MACs, PoE and optics. "+
		"Missing or failed optional readings are explicitly marked unavailable; absence is not proof of a fault.", f.diagnose)
	result.Params = []action.Param{
		{Name: paramPort, Type: action.String, Required: true, Description: "Exact SNMP ifName or numeric ifIndex."},
		{
			Name:        paramInterval,
			Type:        action.String,
			Required:    false,
			Description: "Time between error readings, from 1s (the default) to 5m; a bare number is seconds.",
		},
	}

	return result
}

func (f *functions) diagnose(ctx context.Context, req *action.Request) error {
	wait, err := interval(cmp.Or(req.Args.String(paramInterval), "1s"))
	if err != nil {
		return err
	}

	client, err := f.open(req)
	if err != nil {
		return err
	}

	list, err := ports(ctx, client)
	if err != nil {
		return err
	}

	selected, err := selectPort(list, req.Args.String(paramPort))
	if err != nil {
		return err
	}

	req.Printf(
		"%s: %s (ifIndex %d), observed %s",
		req.Name,
		selected.name,
		selected.index,
		time.Now().UTC().Format(time.RFC3339),
	)

	err = diagnoseState(ctx, req, client, selected)
	if err != nil {
		return err
	}

	for _, section := range []struct {
		run  func() error
		name string
	}{
		{name: "errors", run: func() error { return f.diagnoseErrors(ctx, req, client, selected, wait) }},
		{name: "VLAN", run: func() error { return diagnoseVLAN(ctx, req, client, selected) }},
		{name: "LLDP", run: func() error { return diagnoseLLDP(ctx, req, client, selected, list) }},
		{name: "MAC", run: func() error { return diagnoseMACs(ctx, req, client, selected) }},
		{name: "PoE", run: func() error { return diagnosePoE(ctx, req, client, selected, list) }},
		{name: "optics", run: func() error { return diagnoseOptics(ctx, req, client, selected, list) }},
	} {
		if ctx.Err() != nil {
			return fmt.Errorf("diagnose port: %w", ctx.Err())
		}

		err = section.run()

		if ctx.Err() != nil {
			return fmt.Errorf("diagnose port: %w", ctx.Err())
		}

		if err != nil {
			req.Printf("%s: unavailable: %v", section.name, err)
		}
	}

	return nil
}

func selectPort(list []port, query string) (port, error) {
	var matches []port

	for _, item := range list {
		if item.name == query || strconv.Itoa(item.index) == query {
			matches = append(matches, item)
		}
	}

	if len(matches) != 1 {
		return port{}, fmt.Errorf(
			"%w: port %q matches %d Ethernet interfaces; use an exact ifName or ifIndex",
			action.ErrArguments,
			query,
			len(matches),
		)
	}

	return matches[0], nil
}

func diagnoseState(ctx context.Context, req *action.Request, client snmpclient.Agent, selected port) error {
	values, err := get(ctx, client, []int{selected.index}, ifAdminStatus, ifHighSpeed, ifSpeed)
	if err != nil {
		return err
	}

	key := strconv.Itoa(selected.index)
	admin := pick(values[0][key].Value, map[string]string{"1": "up", "2": "disabled", "3": "testing"})

	speed := missing
	high, highErr := strconv.ParseUint(values[1][key].Value, 10, 64)

	low, lowErr := strconv.ParseUint(values[2][key].Value, 10, 64)
	if highErr == nil && high > 0 {
		speed = strconv.FormatUint(high, 10) + megabits
	} else if lowErr == nil && low > 0 {
		speed = strconv.FormatFloat(float64(low)/megabit, 'f', -1, 64) + megabits
	}

	req.Printf(
		"state: admin=%s link=%s speed=%s description=%s",
		admin,
		selected.status,
		speed,
		valueOr(selected.alias),
	)

	return nil
}

type errorSample struct {
	uptime   string
	counters []table
}

// resetSince checks the agent uptime and the final column, the discontinuity marker of each interface.
// The second result says whether both markers were available in both samples.
func (s errorSample) resetSince(before errorSample, key string) (bool, bool) {
	first := before.counters[len(before.counters)-1][key].Value
	second := s.counters[len(s.counters)-1][key].Value
	startUp, startErr := strconv.ParseUint(before.uptime, 10, 64)
	endUp, endErr := strconv.ParseUint(s.uptime, 10, 64)
	markers := first != "" && second != ""
	uptimes := startErr == nil && endErr == nil

	return (markers && first != second) || (uptimes && endUp < startUp), markers && uptimes
}

func sampleErrors(ctx context.Context, client snmpclient.Agent, indexes []int, extra ...string) (errorSample, error) {
	columns := append(errorColumns(), extra...)
	columns = append(columns, ifDiscontinuity)

	values, err := get(ctx, client, indexes, columns...)
	if err != nil {
		return errorSample{}, err
	}

	uptime, err := client.Get(ctx, sysUpTime)
	if err != nil {
		return errorSample{}, err
	}

	result := errorSample{counters: values, uptime: ""}
	if len(uptime) == 1 {
		result.uptime = uptime[0].Value
	}

	return result, nil
}

func (f *functions) diagnoseErrors(
	ctx context.Context,
	req *action.Request,
	client snmpclient.Agent,
	selected port,
	wait time.Duration,
) error {
	before, err := sampleErrors(ctx, client, []int{selected.index})
	if err != nil {
		return err
	}

	started := time.Now()

	req.Statusf("%s: reading %s counters again in %s", req.Name, selected.name, wait)

	err = f.wait(ctx, wait)
	if err != nil {
		return err
	}

	after, err := sampleErrors(ctx, client, []int{selected.index})
	if err != nil {
		return err
	}

	return printDiagnosticErrors(req, before, after, strconv.Itoa(selected.index), time.Since(started), wait)
}

func printDiagnosticErrors(
	req *action.Request,
	before, after errorSample,
	key string,
	elapsed, wait time.Duration,
) error {
	reset, complete := after.resetSince(before, key)
	if reset {
		req.Printf("errors: %s", unknownGrowth)

		return nil
	}

	req.Printf(
		"errors: sampled over %s (requested %s); '-' means unavailable",
		elapsed.Round(time.Millisecond),
		wait,
	)

	if !complete {
		req.Printf("errors: reset detection incomplete (uptime or discontinuity marker unavailable)")
	}

	growth, _ := errorGrowth(before.counters, after.counters, key)

	rows := [][]string{{"COUNTER", "BEFORE", "AFTER", "GROWTH"}}
	for position, delta := range growth {
		rows = append(
			rows,
			[]string{
				errorHeader()[position+2],
				valueOr(before.counters[position][key].Value),
				valueOr(after.counters[position][key].Value),
				delta,
			},
		)
	}

	return uniform.PrintTable(req, rows)
}

func diagnoseVLAN(ctx context.Context, req *action.Request, client snmpclient.Agent, selected port) error {
	vlans, err := readVlans(ctx, client)
	if err != nil {
		return err
	}

	name := selected.name
	// TP-Link's VLAN MIB omits the interface type prefix used by IF-MIB.
	for _, candidate := range vlans.ports {
		if strings.HasSuffix(name, " "+candidate) {
			name = candidate

			break
		}
	}

	if !slices.Contains(vlans.ports, name) {
		return errNotReported
	}

	row := vlans.portRow(name)
	req.Printf("VLAN: PVID=%s untagged=%s tagged=%s", row[1], row[2], row[3])

	return nil
}
