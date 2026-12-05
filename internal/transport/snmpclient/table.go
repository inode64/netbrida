package snmpclient

import (
	"cmp"
	"context"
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

	slices.SortFunc(indexes, compareIndexes)

	return indexes
}

// compareIndexes orders indexes by their numbers, so that 1.10 follows 1.9.
func compareIndexes(left, right string) int {
	return slices.CompareFunc(strings.Split(left, "."), strings.Split(right, "."), func(a, b string) int {
		first, firstErr := strconv.Atoi(a)
		second, secondErr := strconv.Atoi(b)

		if firstErr != nil || secondErr != nil {
			return strings.Compare(a, b)
		}

		return cmp.Compare(first, second)
	})
}
