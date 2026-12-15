package snmpclient

import (
	"cmp"
	"context"
	"errors"
	"net"
	"slices"
	"strconv"
	"strings"
)

// Table is an SNMP table read by a walk of its entry: its rows by index, and in each row the columns by
// number.
type Table map[string]map[string]Variable

// Walker walks subtrees, as Client does; tests pass fakes.
type Walker interface {
	Walk(ctx context.Context, root string, bulk bool, each func(Variable) error) error
}

// ReadTable walks the entry of a table, such as ".1.3.6.1.2.1.43.11.1.1", with GETNEXT.
func ReadTable(ctx context.Context, walker Walker, entry string) (Table, error) {
	rows := Table{}
	prefix := strings.TrimPrefix(entry, ".") + "."

	err := walker.Walk(ctx, entry, false, func(variable Variable) error {
		column, index, found := strings.Cut(strings.TrimPrefix(variable.OID, prefix), ".")
		if !found {
			return nil
		}

		if rows[index] == nil {
			rows[index] = map[string]Variable{}
		}

		rows[index][column] = variable

		return nil
	})
	if err != nil {
		return nil, err
	}

	return rows, nil
}

// Text is a cell as text without surrounding spaces; empty when the table lacks it.
func (t Table) Text(index, column string) string {
	return strings.TrimSpace(t[index][column].Text())
}

// Indexes are the indexes of the rows under prefix, such as the rows of one printer in a Printer-MIB
// table, or of every row when prefix is empty, in numeric order.
func (t Table) Indexes(prefix string) []string {
	var indexes []string

	for index := range t {
		if prefix == "" || strings.HasPrefix(index, prefix+".") {
			indexes = append(indexes, index)
		}
	}

	slices.SortFunc(indexes, CompareOIDs)

	return indexes
}

// MACIndex reads the last six decimal arcs of a forwarding table index as a MAC address and
// returns it with the prefix, if any. An invalid address yields two empty strings.
func MACIndex(index string) (string, string) {
	const octets = 6

	address := make(net.HardwareAddr, octets)
	for pos := len(address) - 1; pos >= 0; pos-- {
		prefix, arc, found := strings.CutLast(index, ".")
		if !found {
			prefix, arc = "", index
		}

		value, err := strconv.ParseUint(arc, 10, 8)
		if err != nil {
			return "", ""
		}

		address[pos] = byte(value)
		index = prefix
	}

	return address.String(), index
}

// CompareOIDs orders numeric OIDs, or the indexes of table rows, arc by arc, so that 1.10 follows 1.9. A
// leading dot is ignored.
func CompareOIDs(left, right string) int {
	left, right = strings.TrimPrefix(left, "."), strings.TrimPrefix(right, ".")

	for {
		leftArc, leftRest, leftMore := strings.Cut(left, ".")
		rightArc, rightRest, rightMore := strings.Cut(right, ".")

		if order := compareArc(leftArc, rightArc); order != 0 {
			return order
		}

		switch {
		case !leftMore && !rightMore:
			return 0
		case !leftMore:
			return -1
		case !rightMore:
			return 1
		}

		left, right = leftRest, rightRest
	}
}

// compareArc compares two decimal arcs of any length without converting them, as an arc may exceed int64.
func compareArc(left, right string) int {
	left, right = strings.TrimLeft(left, "0"), strings.TrimLeft(right, "0")
	if len(left) != len(right) {
		return cmp.Compare(len(left), len(right))
	}

	return strings.Compare(left, right)
}

// ReadUnorderedTable is ReadTable for agents whose table indexes are not lexicographically ordered,
// such as LLDP time marks on some switches. Repeated OIDs and excessive walks still fail.
func ReadUnorderedTable(ctx context.Context, walker Walker, entry string) (Table, error) {
	if client, ok := walker.(*Client); ok {
		return ReadTable(ctx, unorderedWalker{client: client}, entry)
	}

	return ReadTable(ctx, walker, entry)
}

type unorderedWalker struct{ client *Client }

// Unordered is agent with walks that take indexes out of lexicographic order, as ReadUnorderedTable does, for
// agents such as a TP-Link SG3428 that walks its forwarding table out of order now and then.
//
//nolint:ireturn // It stands for the agent it wraps.
func Unordered(agent Agent) Agent {
	if client, ok := agent.(*Client); ok {
		return unorderedAgent{Client: client}
	}

	return agent
}

type unorderedAgent struct{ *Client }

func (u unorderedAgent) Walk(ctx context.Context, root string, _ bool, each func(Variable) error) error {
	return u.walkUnordered(ctx, root, each)
}

func (w unorderedWalker) Walk(ctx context.Context, root string, _ bool, each func(Variable) error) error {
	return w.client.walkUnordered(ctx, root, each)
}

// Refreshed is agent with walks that first ask for one object of the subtree. Some agents fill a table, such as
// the forwarding table, when asked: a TP-Link SG2210MP 4.20 that sat idle for a minute answers that first
// request with its last row only, which ends the walk there, and the whole table right after.
//
//nolint:ireturn // It stands for the agent it wraps.
func Refreshed(agent Agent) Agent { return refreshed{Agent: agent} }

type refreshed struct{ Agent }

var errAsked = errors.New("asked once")

func (r refreshed) Walk(ctx context.Context, root string, bulk bool, each func(Variable) error) error {
	err := r.Agent.Walk(ctx, root, false, func(Variable) error { return errAsked })
	if err != nil && !errors.Is(err, errAsked) {
		return err
	}

	return r.Agent.Walk(ctx, root, bulk, each)
}
