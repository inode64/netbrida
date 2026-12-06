package snmpclient_test

import (
	"testing"

	"github.com/inode64/netbrida/internal/transport/snmpclient"
)

func TestIncreaseWrapsOnlyThirtyTwoBitCounters(t *testing.T) {
	t.Parallel()

	counter := func(kind, value string) snmpclient.Variable {
		return snmpclient.Variable{OID: "1", Type: kind, Value: value}
	}

	for _, test := range []struct {
		first, second snmpclient.Variable
		want          uint64
		known         bool
	}{
		{
			first: counter(snmpclient.TagCounter32, "4294967290"), second: counter(snmpclient.TagCounter32, "5"),
			want: 11, known: true,
		},
		{
			first: counter(snmpclient.TagCounter64, "900"), second: counter(snmpclient.TagCounter64, "5"),
			want: 0, known: false,
		},
		{
			first: counter(snmpclient.TagCounter64, "5"), second: counter(snmpclient.TagCounter64, "900"),
			want: 895, known: true,
		},
	} {
		got, known := snmpclient.Increase(test.first, test.second)
		if got != test.want || known != test.known {
			t.Errorf("Increase(%s, %s) = %d, %t", test.first.Value, test.second.Value, got, known)
		}
	}
}
