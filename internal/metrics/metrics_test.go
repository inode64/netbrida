package metrics_test

import (
	"testing"
	"time"

	"github.com/inode64/netbrida/internal/metrics"
)

func TestTextIsThePrometheusFormat(t *testing.T) {
	t.Parallel()

	plain := metrics.NewGauge("netbrida_plain_seconds", "Without labels.")
	plain.Set(metrics.Seconds(time.UnixMilli(1767607200250)))

	labelled := metrics.NewGauge("netbrida_labelled", "With labels.", "one", "two")
	labelled.Set(0, "a", `quote " slash \ line`+"\n")
	labelled.Set(metrics.Seconds(time.Time{}), "b", "")

	want := `# HELP netbrida_plain_seconds Without labels.
# TYPE netbrida_plain_seconds gauge
netbrida_plain_seconds 1767607200.25
# HELP netbrida_labelled With labels.
# TYPE netbrida_labelled gauge
netbrida_labelled{one="a",two="quote \" slash \\ line\n"} 0
netbrida_labelled{one="b",two=""} 0
`

	got := metrics.Text([]*metrics.Gauge{plain, metrics.NewGauge("netbrida_empty", "Without samples."), labelled})
	if got != want {
		t.Errorf("Text = %s; want %s", got, want)
	}
}
