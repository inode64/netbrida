package snmpclient

import (
	"cmp"
	"context"
	"slices"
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

// CompareOIDs orders numeric OIDs, or the indexes of table rows, arc by arc, so that 1.10 follows 1.9. A
// leading dot is ignored.
func CompareOIDs(left, right string) int {
	leftArcs := strings.Split(strings.TrimPrefix(left, "."), ".")
	rightArcs := strings.Split(strings.TrimPrefix(right, "."), ".")

	for index := range min(len(leftArcs), len(rightArcs)) {
		order := compareArc(leftArcs[index], rightArcs[index])
		if order != 0 {
			return order
		}
	}

	return cmp.Compare(len(leftArcs), len(rightArcs))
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

func (w unorderedWalker) Walk(ctx context.Context, root string, _ bool, each func(Variable) error) error {
	return w.client.walk(ctx, root, false, true, each)
}
