package snmpports

import (
	"context"
	"fmt"
	"strconv"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/transport/snmpclient"
)

const interfaceReadTimeout = 15 * time.Second

// interfaceData supplements the native web/console listing. Missing counters stay unknown, never zero.
type interfaceData struct {
	media  map[int]string
	ports  []port
	values []table
}

// PrintPorts keeps the native port names and adds connection types and optional SNMP error counters.
func PrintPorts(ctx context.Context, req *action.Request, list []uniform.Port) error {
	return (&functions{connect: snmpclient.Open, wait: nil}).printPorts(ctx, req, list)
}

func (f *functions) printPorts(ctx context.Context, req *action.Request, list []uniform.Port) error {
	readCtx, cancel := context.WithTimeout(ctx, interfaceReadTimeout)
	defer cancel()

	data, notes := f.interfaceData(readCtx, req)

	if ctx.Err() != nil {
		return fmt.Errorf("list ports: %w", ctx.Err())
	}

	matches := matchInterfaces(list, data.ports)
	rows := [][]string{{
		headPort, headStatus, "SPEED", "CONNECTION", "CRC", "IN-ERRORS", "IN-DISCARDS",
		"OUT-ERRORS", "OUT-DISCARDS", headDescription,
	}}
	unmatched := 0

	for index, item := range list {
		matched, found := matches[index]
		if !found {
			unmatched++
		}

		rows = append(rows, interfaceRow(item, matched, data))
	}

	err := uniform.PrintTable(req, rows)
	if err != nil {
		return err
	}

	req.Printf("Counters are cumulative since reset; - means unavailable. Speed is the current link speed.")

	for _, note := range notes {
		req.Printf("%s: %s", req.Name, note)
	}

	if len(data.ports) > 0 && unmatched > 0 {
		req.Printf(
			"%s: %d ports could not be matched unambiguously to an SNMP interface; their counters are unavailable",
			req.Name,
			unmatched,
		)
	}

	return nil
}

func (f *functions) interfaceData(ctx context.Context, req *action.Request) (interfaceData, []string) {
	data := interfaceData{media: nil, ports: nil, values: nil}

	client, err := f.open(req)
	if err != nil {
		return data, []string{"SNMP details unavailable: " + err.Error()}
	}

	data.ports, err = ports(ctx, client)
	if err != nil {
		return data, []string{"SNMP details unavailable: " + err.Error()}
	}

	columns := append(errorColumns(), ifHighSpeed, ifSpeed)

	data.values, err = get(ctx, client, portIndexes(data.ports), columns...)
	if err != nil {
		return data, []string{"SNMP counters and speed unavailable: " + err.Error()}
	}

	data.media, err = interfaceMedia(ctx, client)
	if err != nil {
		return data, []string{"SNMP connection types unavailable: " + err.Error()}
	}

	return data, nil
}

func interfaceRow(item uniform.Port, matched port, data interfaceData) []string {
	description := item.Description
	if description == "" {
		description = matched.alias
	}

	connection := item.Connection
	if connection == "" {
		connection = namedMedium(matched.name)
	}

	if connection == "" {
		connection = data.media[matched.index]
	}

	speed := item.Speed
	if speed == "" && item.Status == uniform.StatusUp && matched.status == uniform.StatusUp {
		speed = interfaceSpeed(data.values, matched.index)
	}

	row := []string{item.Name, item.Status, valueOr(speed), valueOr(connection)}

	for column := range len(errorColumns()) {
		count := missing
		if column < len(data.values) && matched.index > 0 {
			count = validCounter(data.values[column][strconv.Itoa(matched.index)].Value)
		}

		row = append(row, count)
	}

	return append(row, valueOr(description))
}

func validCounter(value string) string {
	count, err := strconv.ParseUint(value, 10, 64)
	if err != nil {
		return missing
	}

	return strconv.FormatUint(count, 10)
}

func interfaceSpeed(values []table, index int) string {
	first := len(errorColumns())
	if len(values) < first+2 || index <= 0 {
		return ""
	}

	key := strconv.Itoa(index)

	return linkSpeed(values[first][key].Value, values[first+1][key].Value)
}

// linkSpeed is the speed of a link as ifHighSpeed tells it, in Mbit/s, or else as ifSpeed does, in bit/s;
// empty when neither tells one.
func linkSpeed(highSpeed, speed string) string {
	high, err := strconv.ParseUint(highSpeed, 10, 32)
	if err == nil && high > 0 {
		return strconv.FormatUint(high, 10) + megabits
	}

	low, err := strconv.ParseUint(speed, 10, 32)
	// ifSpeed saturates at UINT32_MAX; that sentinel is not a measured link speed.
	if err != nil || low == 0 || low == 1<<32-1 {
		return ""
	}

	return strconv.FormatFloat(float64(low)/megabit, 'f', -1, 64) + megabits
}
