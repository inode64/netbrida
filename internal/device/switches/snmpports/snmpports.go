// Package snmpports reads what switches publish about their ports by SNMP: power over Ethernet, error
// counters and the diagnostics of optical transceivers. It reads the standard MIBs and the tables of the
// TP-Link, D-Link and FS MIBs, so it works the same on every family, with the community of the configuration,
// and never changes the switch.
package snmpports

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"
	"time"
	"unicode"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/transport/snmpclient"
)

const (
	requestTimeout = 5 * time.Second
	retries        = 1
	// getSize is how many objects one GET asks for: small enough for agents that refuse large requests.
	getSize = 20
	missing = "-"
)

// IF-MIB and EtherLike-MIB columns, indexed by ifIndex.
const (
	ifDescr      = ".1.3.6.1.2.1.2.2.1.2"
	ifType       = ".1.3.6.1.2.1.2.2.1.3"
	ifOperStatus = ".1.3.6.1.2.1.2.2.1.8"
	ifInDiscards = ".1.3.6.1.2.1.2.2.1.13"
	ifInErrors   = ".1.3.6.1.2.1.2.2.1.14"
	ifOutDiscard = ".1.3.6.1.2.1.2.2.1.19"
	ifOutErrors  = ".1.3.6.1.2.1.2.2.1.20"
	ifName       = ".1.3.6.1.2.1.31.1.1.1.1"
	ifAlias      = ".1.3.6.1.2.1.31.1.1.1.18"
	fcsErrors    = ".1.3.6.1.2.1.10.7.2.1.3"
)

var (
	// ErrNoCommunity reports SNMP functions run without a community in the configuration.
	ErrNoCommunity = errors.New("no SNMP community: set global.snmp.community or community_file")
	errNoPorts     = errors.New("the SNMP agent lists no Ethernet ports")
)

// ethernet tells whether an ifType is a physical Ethernet port: ethernetCsmacd, iso88023Csmacd, fastEther,
// fastEtherFX or gigabitEthernet. VLAN and other virtual interfaces, of which some switches list thousands,
// are left out.
func ethernet(kind string) bool {
	switch kind {
	case "6", "7", "62", "69", "117":
		return true
	default:
		return false
	}
}

// agent is the SNMP access the functions need; tests replace snmpclient with a fake.
type agent interface {
	Get(ctx context.Context, oids ...string) ([]snmpclient.Variable, error)
	Walk(ctx context.Context, root string, bulk bool, each func(snmpclient.Variable) error) error
}

type functions struct {
	connect func(host string, options *snmpclient.Options) agent
	// wait sleeps between two readings of the counters; tests replace it.
	wait func(ctx context.Context, interval time.Duration) error
}

// Specs returns the functions, for every switch family.
func Specs() []*action.Spec {
	return (&functions{connect: connectSNMP, wait: sleep}).specs()
}

// sleep waits for interval or until ctx ends.
func sleep(ctx context.Context, interval time.Duration) error {
	timer := time.NewTimer(interval)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		return fmt.Errorf("wait: %w", ctx.Err())
	case <-timer.C:
		return nil
	}
}

//nolint:ireturn // Tests swap the SNMP client through the agent interface.
func connectSNMP(host string, options *snmpclient.Options) agent {
	return snmpclient.New(host, options)
}

func (f *functions) specs() []*action.Spec {
	return []*action.Spec{
		spec("poe", "Show power over Ethernet by SNMP, read only: per port whether PoE is enabled, the "+
			"detection status, the class of the powered device and the watts it draws, and the budget of the "+
			"switch. Reads POWER-ETHERNET-MIB and the TP-Link and D-Link PoE MIBs; the watts per port come "+
			"only from the vendor MIBs.", f.poe),
		errorsSpec(f.counters),
		spec("optics", "Show the diagnostics (DOM/DDM) of optical transceivers by SNMP, read only: "+
			"temperature, voltage, bias current and transmitted and received optical power in dBm, from the "+
			"TP-Link, D-Link (DLINKSW-DDM-MIB) and FS tables. Ports without a module, or with one without "+
			"diagnostics, are not listed.", f.optics),
		f.vlansSpec(),
	}
}

func spec(name, summary string, run func(context.Context, *action.Request) error) *action.Spec {
	return &action.Spec{
		Run: run, Kind: config.KindSwitch, Name: name, Summary: summary + " Port names are the ifName of SNMP.",
		Families: nil, Params: nil, Change: nil, Level: config.LevelRead,
	}
}

// open connects to the agent of the switch with the community of the configuration.
//
//nolint:ireturn // The agent interface lets tests replace the SNMP client.
func (f *functions) open(req *action.Request) (agent, error) {
	community, err := req.Community()
	if err != nil {
		return nil, err
	}

	if community == "" {
		return nil, ErrNoCommunity
	}

	return f.connect(req.Address(), &snmpclient.Options{
		Community: community, Timeout: requestTimeout, Retries: retries, Port: 0,
	}), nil
}

// table is a walked column: values by the index after the column OID, such as "9" or "1.9".
type table map[string]snmpclient.Variable

// walk reads the instances under each column into one table per column.
func walk(ctx context.Context, client agent, columns ...string) ([]table, error) {
	tables := make([]table, len(columns))

	for position, column := range columns {
		tables[position] = table{}
		prefix := strings.TrimPrefix(column, ".") + "."

		err := client.Walk(ctx, column, false, func(variable snmpclient.Variable) error {
			if index, found := strings.CutPrefix(variable.OID, prefix); found {
				tables[position][index] = variable
			}

			return nil
		})
		if err != nil {
			return nil, err
		}
	}

	return tables, nil
}

// get reads each column for each index, a few objects per request; objects the agent lacks are left out.
func get(ctx context.Context, client agent, indexes []int, columns ...string) ([]table, error) {
	tables := make([]table, len(columns))
	for position := range tables {
		tables[position] = table{}
	}

	oids := make([]string, 0, len(indexes)*len(columns))

	for _, index := range indexes {
		for _, column := range columns {
			oids = append(oids, column+"."+strconv.Itoa(index))
		}
	}

	for chunk := range slices.Chunk(oids, getSize) {
		variables, err := client.Get(ctx, chunk...)
		if err != nil {
			return nil, err
		}

		for _, variable := range variables {
			store(tables, columns, variable)
		}
	}

	return tables, nil
}

// store puts variable in the table of the column it belongs to.
func store(tables []table, columns []string, variable snmpclient.Variable) {
	for position, column := range columns {
		if index, found := strings.CutPrefix(variable.OID, strings.TrimPrefix(column, ".")+"."); found {
			tables[position][index] = variable
		}
	}
}

// port is one Ethernet port of IF-MIB.
type port struct {
	name, alias, status string
	index               int
}

// ports reads the Ethernet ports: their types by a walk, then names, descriptions and states of those only.
func ports(ctx context.Context, client agent) ([]port, error) {
	types, err := walk(ctx, client, ifType)
	if err != nil {
		return nil, err
	}

	var indexes []int

	for index, variable := range types[0] {
		number, convertErr := strconv.Atoi(index)
		if convertErr == nil && ethernet(variable.Value) {
			indexes = append(indexes, number)
		}
	}

	if len(indexes) == 0 {
		return nil, errNoPorts
	}

	slices.Sort(indexes)

	columns, err := get(ctx, client, indexes, ifName, ifDescr, ifAlias, ifOperStatus)
	if err != nil {
		return nil, err
	}

	list := make([]port, 0, len(indexes))

	for _, index := range indexes {
		key := strconv.Itoa(index)

		name := columns[0][key].Display()
		if name == "" {
			name = columns[1][key].Display()
		}

		if name == "" {
			name = key
		}

		list = append(list, port{
			name: name, alias: columns[2][key].Display(), status: operStatus(columns[3][key].Value), index: index,
		})
	}

	return list, nil
}

// operStatus names the ifOperStatus values.
func operStatus(value string) string {
	names := map[string]string{
		"1": "up", "2": "down", "3": "testing", "4": "unknown", "5": "dormant", "6": "absent",
		"7": "lowerLayerDown",
	}

	if name, found := names[value]; found {
		return name
	}

	return missing
}

// named finds the port a vendor table means by a port number. With group, the unit of a stack in PoE tables
// (0 when the table has none), the only port named group/0/number goes first: TP-Link names its ports so,
// and its ifIndex number may be a VLAN interface it reports as Ethernet, such as Vlan-interface1. Then the
// port with that ifIndex, else the only one whose name ends in that number, as "gigabitEthernet 1/0/9" for 9.
func named(list []port, group, number int) string {
	if group > 0 {
		if name := onlyEnding(list, strconv.Itoa(group)+"/0/"+strconv.Itoa(number)); name != "" {
			return name
		}
	}

	for _, item := range list {
		if item.index == number {
			return item.name
		}
	}

	return onlyEnding(list, strconv.Itoa(number))
}

// onlyEnding is the name of the only port whose name ends in suffix after a non-digit.
func onlyEnding(list []port, suffix string) string {
	var found []string

	for _, item := range list {
		before, ok := strings.CutSuffix(item.name, suffix)
		if ok && (before == "" || !unicode.IsDigit(rune(before[len(before)-1]))) {
			found = append(found, item.name)
		}
	}

	if len(found) == 1 {
		return found[0]
	}

	return ""
}

// printTable writes rows under header as aligned columns, in one masked write.
func printTable(req *action.Request, header []string, rows [][]string) error {
	var text bytes.Buffer

	writer := tabwriter.NewWriter(&text, 0, 0, 2, ' ', 0) //nolint:mnd // Two spaces between columns.

	_, err := fmt.Fprintln(writer, strings.Join(header, "\t"))

	for _, row := range rows {
		if err != nil {
			break
		}

		_, err = fmt.Fprintln(writer, strings.Join(row, "\t"))
	}

	if err == nil {
		err = writer.Flush()
	}

	if err != nil {
		return fmt.Errorf("format table: %w", err)
	}

	_, err = req.Write(text.Bytes())

	return err
}

func (f *functions) counters(ctx context.Context, req *action.Request) error {
	if req.Args.Has("interval") {
		return f.growth(ctx, req)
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

	counters, err := get(ctx, client, indexes, fcsErrors, ifInErrors, ifInDiscards, ifOutErrors, ifOutDiscard)
	if err != nil {
		return err
	}

	rows := make([][]string, 0, len(list))
	withErrors := 0

	for _, item := range list {
		row := []string{item.name, item.status}
		counted := false

		for _, column := range counters {
			value := missing
			if variable, found := column[strconv.Itoa(item.index)]; found {
				value = variable.Value
				counted = counted || value != "0"
			}

			row = append(row, value)
		}

		if counted {
			withErrors++
		}

		rows = append(rows, append(row, item.alias))
	}

	req.Printf("%s: %d of %d Ethernet ports have errors or discards", req.Name, withErrors, len(list))

	return printTable(req, append(errorHeader(), headDescription), rows)
}
