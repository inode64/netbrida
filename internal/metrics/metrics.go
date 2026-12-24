// Package metrics writes what netbrida keeps in the Prometheus text format.
package metrics

import (
	"strconv"
	"strings"
	"time"
)

// Gauge is one metric, with its value for each set of labels.
type Gauge struct {
	name, help string
	labels     []string
	samples    []byte
}

// NewGauge returns a gauge without samples, which Text leaves out.
func NewGauge(name, help string, labels ...string) *Gauge {
	return &Gauge{name: name, help: help, labels: labels, samples: nil}
}

// Set adds a sample with the values of the labels, in their order.
func (g *Gauge) Set(value float64, labels ...string) {
	pairs := make([]string, 0, len(labels))
	for index, label := range labels {
		pairs = append(pairs, g.labels[index]+`="`+escape(label)+`"`)
	}

	g.samples = append(g.samples, g.name...)
	if len(pairs) > 0 {
		g.samples = append(g.samples, "{"+strings.Join(pairs, ",")+"}"...)
	}

	g.samples = append(g.samples, ' ')
	g.samples = strconv.AppendFloat(g.samples, value, 'f', -1, 64) //nolint:mnd // The bits of a float64.
	g.samples = append(g.samples, '\n')
}

func escape(label string) string {
	return strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", `\n`).Replace(label)
}

// Seconds is a time as Prometheus takes it, 0 for the zero time.
func Seconds(at time.Time) float64 {
	if at.IsZero() {
		return 0
	}

	return time.Duration(at.UnixNano()).Round(time.Millisecond).Seconds()
}

// Text is the exposition of the gauges that have samples.
func Text(gauges []*Gauge) string {
	var text []byte

	for _, gauge := range gauges {
		if len(gauge.samples) > 0 {
			text = append(text, "# HELP "+gauge.name+" "+gauge.help+"\n# TYPE "+gauge.name+" gauge\n"...)
			text = append(text, gauge.samples...)
		}
	}

	return string(text)
}
