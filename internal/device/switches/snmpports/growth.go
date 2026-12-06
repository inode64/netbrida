package snmpports

import (
	"context"
	"fmt"
	"math"
	"strconv"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/transport/snmpclient"
)

// IF-MIB traffic counters and the speed of each interface in Mbit/s.
const (
	ifHCInOctets  = ".1.3.6.1.2.1.31.1.1.1.6"
	ifHCOutOctets = ".1.3.6.1.2.1.31.1.1.1.10"
	ifHighSpeed   = ".1.3.6.1.2.1.31.1.1.1.15"
)

// Positions of the traffic columns after errorColumns in a reading.
const (
	columnIn = iota + 5
	columnOut
	columnSpeed
)

const (
	defaultSaturation = 80
	mostInterval      = 5 * time.Minute
	percent           = 100
	megabit           = 1e6
	counter32Wrap     = 1 << 32
)

func errorsSpec(run func(context.Context, *action.Request) error) *action.Spec {
	counters := spec("errors", "Show the error counters of the Ethernet ports by SNMP, read only: CRC (FCS) "+
		"errors, input and output errors and discards, from IF-MIB and EtherLike-MIB. The counters run since "+
		"the switch started or they were cleared. With interval, the counters are read twice that far apart "+
		"and only the ports whose errors or discards grew, or whose traffic in either direction reached "+
		"saturation of their speed, are shown, with the growth and the traffic of the interval.", run)
	counters.Params = []action.Param{
		{
			Name: "interval", Type: action.String, Required: false,
			Description: "Time between the two readings, such as 10s or 1m, from 1s to 5m; a bare number is seconds.",
		},
		{
			Name: "saturation", Type: action.Integer, Required: false,
			Description: "Percent of the port speed that counts as saturated, with interval (default 80).",
		},
	}

	return counters
}

// Headings the tables of several functions share.
const (
	headPort        = "PORT"
	headStatus      = "STATUS"
	headDescription = "DESCRIPTION"
)

// errorHeader heads the port, its status and the error columns, in the order of errorColumns.
func errorHeader() []string {
	return []string{headPort, headStatus, "CRC", "IN-ERRORS", "IN-DISCARDS", "OUT-ERRORS", "OUT-DISCARDS"}
}

// errorColumns are the counters errors shows, in its column order.
func errorColumns() []string {
	return []string{fcsErrors, ifInErrors, ifInDiscards, ifOutErrors, ifOutDiscard}
}

// interval reads the interval parameter: a duration, or a bare number of seconds. Below a second the time the
// readings themselves take would weigh on the rates, which divide by the interval alone.
func interval(value string) (time.Duration, error) {
	wait, err := time.ParseDuration(value)
	if err != nil {
		wait, err = time.ParseDuration(value + "s")
	}

	if err != nil || wait < time.Second || wait > mostInterval {
		return 0, fmt.Errorf("%w: interval %q is not a duration from 1s to %s", action.ErrArguments, value,
			mostInterval)
	}

	return wait, nil
}

// growth reads the counters twice, interval apart, and shows the ports that grew errors or are saturated.
func (f *functions) growth(ctx context.Context, req *action.Request) error {
	wait, err := interval(req.Args.String("interval"))
	if err != nil {
		return err
	}

	saturation := defaultSaturation
	if req.Args.Has("saturation") {
		saturation = req.Args.Int("saturation")
		if saturation < 1 || saturation > percent {
			return fmt.Errorf("%w: saturation must be between 1 and 100", action.ErrArguments)
		}
	}

	client, err := f.open(req)
	if err != nil {
		return err
	}

	list, err := ports(ctx, client)
	if err != nil {
		return err
	}

	indexes := make([]int, 0, len(list))
	for _, item := range list {
		indexes = append(indexes, item.index)
	}

	columns := append(errorColumns(), ifHCInOctets, ifHCOutOctets, ifHighSpeed)

	before, err := get(ctx, client, indexes, columns...)
	if err != nil {
		return err
	}

	req.Statusf("%s: reading the counters again in %s", req.Name, wait)

	err = f.wait(ctx, wait)
	if err != nil {
		return err
	}

	after, err := get(ctx, client, indexes, columns...)
	if err != nil {
		return err
	}

	// The interval stands for the time between the readings: each takes a fraction of a second.
	return printGrowth(req, list, before, after, wait, saturation)
}

func printGrowth(req *action.Request, list []port, before, after []table, wait time.Duration, saturation int) error {
	var rows [][]string

	grew, saturated := 0, 0

	for _, item := range list {
		key := strconv.Itoa(item.index)
		row, grown := errorGrowth(before, after, key)
		row = append([]string{item.name, item.status}, row...)

		// A missing speed is no speed: the traffic shows without its share.
		speed, _ := strconv.ParseFloat(after[columnSpeed][key].Value, 64) //nolint:errcheck // See above.
		inbound, inFull := traffic(before[columnIn][key], after[columnIn][key], wait, speed, saturation)
		outbound, outFull := traffic(before[columnOut][key], after[columnOut][key], wait, speed, saturation)

		if grown {
			grew++
		}

		if inFull || outFull {
			saturated++
		}

		if grown || inFull || outFull {
			rows = append(rows, append(row, inbound, outbound, item.alias))
		}
	}

	req.Printf("%s: in %s, %d of %d Ethernet ports grew errors or discards, %d reached %d%% of their speed",
		req.Name, wait, grew, len(list), saturated, saturation)

	if len(rows) == 0 {
		return nil
	}

	return uniform.PrintTable(req, append([][]string{append(errorHeader(), "IN", "OUT", headDescription)}, rows...))
}

// errorGrowth shows how much each error counter of the port key grew, and whether any did.
func errorGrowth(before, after []table, key string) ([]string, bool) {
	row := make([]string, 0, len(errorColumns()))
	grown := false

	for position := range errorColumns() {
		delta, known := increase(before[position][key], after[position][key])
		value := missing

		if known {
			value = "+" + strconv.FormatUint(delta, 10)
			grown = grown || delta > 0
		}

		row = append(row, value)
	}

	return row, grown
}

// increase is how much a counter grew between two readings; a 32-bit counter may wrap once, and a counter
// that went back otherwise was cleared, so its growth is unknown.
func increase(first, second snmpclient.Variable) (uint64, bool) {
	start, startErr := strconv.ParseUint(first.Value, 10, 64)
	end, endErr := strconv.ParseUint(second.Value, 10, 64)

	switch {
	case startErr != nil || endErr != nil:
		return 0, false
	case end >= start:
		return end - start, true
	case second.Type == snmpclient.TagCounter32:
		return end + counter32Wrap - start, true
	default:
		return 0, false
	}
}

// traffic shows the rate of an octet counter over wait, with the share of speed (Mbit/s) when known, and
// reports whether it reached saturation percent.
func traffic(first, second snmpclient.Variable, wait time.Duration, speed float64, saturation int) (string, bool) {
	octets, known := increase(first, second)
	if !known {
		return missing, false
	}

	bits := float64(octets) * bitsPerOctet / wait.Seconds()
	rate := strconv.FormatFloat(bits/megabit, 'f', 1, 64) + " Mbit/s"

	if speed <= 0 {
		return rate, false
	}

	share := bits / (speed * megabit) * percent

	return fmt.Sprintf("%d%% %s", int(math.Round(share)), rate), share >= float64(saturation)
}
