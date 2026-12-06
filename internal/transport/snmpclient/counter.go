package snmpclient

import "strconv"

const counter32Wrap = 1 << 32

// Increase is how much a counter grew between two readings; a 32-bit counter may wrap once, and a counter
// that went back otherwise was cleared, so its growth is unknown.
func Increase(first, second Variable) (uint64, bool) {
	start, startErr := strconv.ParseUint(first.Value, 10, 64)
	end, endErr := strconv.ParseUint(second.Value, 10, 64)

	switch {
	case startErr != nil || endErr != nil:
		return 0, false
	case end >= start:
		return end - start, true
	case second.Type == TagCounter32:
		return end + counter32Wrap - start, true
	default:
		return 0, false
	}
}
