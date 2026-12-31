package snmpports

import (
	"context"
	"fmt"
	"math"
	"math/bits"
	"slices"
	"strconv"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/transport/snmpclient"
)

// IF-MIB traffic counters.
const (
	ifHCInOctets  = ".1.3.6.1.2.1.31.1.1.1.6"
	ifHCOutOctets = ".1.3.6.1.2.1.31.1.1.1.10"
)

// Positions of the traffic columns after errorColumns in a reading.
const (
	columnIn = iota
	columnOut
	columnHighSpeed
	columnSpeed
)

const (
	defaultSaturation = 80
	mostInterval      = 5 * time.Minute
	percent           = 100
	unknownGrowth     = "growth unknown: counters reset or agent uptime wrapped/restarted during sampling"
)

func errorsSpec(run func(context.Context, *action.Request) error) *action.Spec {
	counters := spec("errors", "Show the error counters of the Ethernet ports by SNMP, read only: CRC (FCS) "+
		"errors, input and output errors and discards, from IF-MIB and EtherLike-MIB. The counters run since "+
		"the switch started or they were cleared. With interval, the counters are read twice that far apart "+
		"and only the ports whose errors or discards grew, or whose traffic in either direction reached "+
		"saturation of their speed, are shown, with the growth and the traffic of the interval. Counter resets "+
		"and agent restarts make the growth unknown.", run)
	counters.Params = []action.Param{
		{
			Name: paramInterval, Type: action.String, Required: false,
			Description: "Time between the two readings, such as 10s or 1m, from 1s to 5m; a bare number is seconds.",
		},
		{
			Name: paramSaturation, Type: action.Integer, Required: false,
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

func errorHeader(details ...string) []string {
	return slices.Concat([]string{headPort, headStatus}, details, counterNames())
}

// The port tables and the single-port diagnosis must label counters in the order of errorColumns.
func counterNames() []string {
	return []string{"CRC", "IN-ERRORS", "IN-DISCARDS", "OUT-ERRORS", "OUT-DISCARDS"}
}

// errorColumns are the counters errors shows, in its column order.
func errorColumns() []string {
	return []string{fcsErrors, ifInErrors, ifInDiscards, ifOutErrors, ifOutDiscard}
}

// interval reads the interval parameter: a duration, or a bare number of seconds. Below a second the time the
// readings themselves take would weigh on the rates.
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
	wait, err := interval(req.Args.String(paramInterval))
	if err != nil {
		return err
	}

	saturation := defaultSaturation
	if req.Args.Has(paramSaturation) {
		saturation = req.Args.Int(paramSaturation)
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

	indexes := portIndexes(list)

	columns := []string{ifHCInOctets, ifHCOutOctets, ifHighSpeed, ifSpeed}

	started := time.Now()

	before, err := sampleErrors(ctx, client, indexes, columns...)
	if err != nil {
		return err
	}

	req.Statusf("%s: reading the counters again in %s", req.Name, wait)

	err = f.wait(ctx, wait)
	if err != nil {
		return err
	}

	// Between the two readings of a counter there is the interval and what the switch took to give all of them.
	elapsed := max(time.Since(started), wait)

	after, err := sampleErrors(ctx, client, indexes, columns...)
	if err != nil {
		return err
	}

	return printGrowth(req, list, before, after, elapsed, saturation)
}

func printGrowth(
	req *action.Request,
	list []port,
	before, after errorSample,
	wait time.Duration,
	saturation int,
) error {
	var rows [][]string

	grew, saturated, untold := 0, 0, 0

	for _, item := range list {
		key := strconv.Itoa(item.index)

		reset, _ := after.resetSince(before, key)
		if reset {
			req.Printf("%s: %s: %s", req.Name, item.name, unknownGrowth)

			continue
		}

		row, grown := errorGrowth(before.counters, after.counters, key)
		row = append([]string{item.name, item.status}, row...)

		inbound, outbound, full := bothWays(before.counters, after.counters, key, wait, saturation)

		if grown {
			grew++
		}

		if full {
			saturated++
		}

		if inbound == missing || outbound == missing {
			untold++
		}

		if grown || full {
			rows = append(rows, append(row, inbound, outbound, item.alias))
		}
	}

	req.Printf("%s: in %s, %d of %d Ethernet ports grew errors or discards, %d reached %d%% of their speed",
		req.Name, wait.Round(time.Millisecond), grew, len(list), saturated, saturation)

	if untold > 0 {
		req.Printf("%s: the switch did not tell the traffic of %d ports", req.Name, untold)
	}

	if len(rows) == 0 {
		return nil
	}

	return uniform.PrintTable(req, append([][]string{append(errorHeader(), "IN", "OUT", headDescription)}, rows...))
}

// bothWays is the traffic in and out of the port key, and whether either way reached saturation.
func bothWays(before, after []table, key string, wait time.Duration, saturation int) (string, string, bool) {
	first := len(errorColumns())
	before, after = before[first:], after[first:]

	// A missing speed is no speed: the traffic shows without its share.
	speed := linkBitsPerSecond(after[columnHighSpeed][key].Value, after[columnSpeed][key].Value)
	inbound, inFull := traffic(before[columnIn][key], after[columnIn][key], wait, speed, saturation)
	outbound, outFull := traffic(before[columnOut][key], after[columnOut][key], wait, speed, saturation)

	return inbound, outbound, inFull || outFull
}

// errorGrowth shows how much each error counter of the port key grew, and whether any did.
func errorGrowth(before, after []table, key string) ([]string, bool) {
	row := make([]string, 0, len(errorColumns()))
	grown := false

	for position := range errorColumns() {
		delta, known := snmpclient.Increase(before[position][key], after[position][key])
		value := missing

		if known {
			value = "+" + strconv.FormatUint(delta, 10)
			grown = grown || delta > 0
		}

		row = append(row, value)
	}

	return row, grown
}

// traffic shows the rate of an octet counter over wait, with the share of the link speed when known, and
// reports whether it reached saturation percent.
func traffic(first, second snmpclient.Variable, wait time.Duration, speed uint64, saturation int) (string, bool) {
	octets, known := snmpclient.Increase(first, second)
	if !known || wait <= 0 {
		return missing, false
	}

	bps := float64(octets) * bitsPerOctet / wait.Seconds()
	rate := strconv.FormatFloat(bps/megabit, 'f', 1, 64) + megabits

	if speed == 0 || saturation <= 0 {
		return rate, false
	}

	// Compare without rounding the rate or the threshold. The products with nanoseconds can exceed
	// 64 bits, but a 32-bit ifHighSpeed in Mbit/s times a percentage fits in 64 bits.
	usedHigh, usedLow := bits.Mul64(octets, bitsPerOctet*percent*uint64(time.Second))
	limitHigh, limitLow := bits.Mul64(speed*uint64(saturation), uint64(wait))
	full := usedHigh > limitHigh || usedHigh == limitHigh && usedLow >= limitLow
	share := bps * percent / float64(speed)

	return fmt.Sprintf("%.0f%% %s", math.Round(share), rate), full
}
