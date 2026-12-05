package airos

import (
	"bytes"
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"text/tabwriter"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/uniform"
)

// linkCommand prints the status airOS keeps for its management agent: one key=value per line, except the
// first line, which holds several separated by commas.
const linkCommand = "mca-status"

// linkField is a line of link and the mca-status keys that carry it, the first one present winning:
// firmware versions name some of them differently.
type linkField struct {
	label string
	unit  string
	keys  []string
}

// Labels and keys margin reads too.
const (
	labelSignal = "signal"
	labelNoise  = "noise"
)

func signalKeys() []string { return []string{"signal", "wlanSignal"} }

func noiseKeys() []string { return []string{"noise", "noisef", "noiseFloor", "wlanNoise"} }

func linkFields() []linkField {
	return []linkField{
		{label: "mode", unit: "", keys: []string{"wlanOpmode"}},
		{label: "ESSID", unit: "", keys: []string{"essid"}},
		{label: "frequency", unit: "MHz", keys: []string{"freq", "wlanFrequency", "centerFreq"}},
		{label: "channel width", unit: "MHz", keys: []string{"chanbw", "chwidth", "wlanChanbw"}},
		{label: labelSignal, unit: "dBm", keys: signalKeys()},
		{label: "RSSI", unit: "", keys: []string{"rssi"}},
		{label: labelNoise, unit: "dBm", keys: noiseKeys()},
		{label: "CCQ", unit: "%", keys: []string{"ccq", "wlanCcq"}},
		{label: "TX rate", unit: "Mbit/s", keys: []string{"wlanTxRate"}},
		{label: "RX rate", unit: "Mbit/s", keys: []string{"wlanRxRate"}},
		{label: "stations", unit: "", keys: []string{"wlanConnections"}},
	}
}

// wireless are the labels of which a radio with a wireless interface gives at least one.
func wireless() []string { return []string{"mode", "frequency", labelSignal} }

func linkSpec() *action.Spec {
	return &action.Spec{
		Run:  func(ctx context.Context, req *action.Request) error { return newHost(req).link(ctx) },
		Kind: config.KindRadio, Name: "link", Families: families(), Change: nil, Level: config.LevelRead,
		Summary: "Show the wireless link from mca-status by SSH, read only: mode, ESSID, frequency, channel " +
			"width, signal, noise and their difference, CCQ, rates, airMAX capacity and the signal of each " +
			"chain. A value this firmware does not report shows as -.",
		Params: []action.Param{{
			Name: "raw", Description: "Also show every line mca-status prints.", Type: action.Boolean,
			Required: false,
		}},
	}
}

func (h *host) link(ctx context.Context) error {
	output, err := h.run(ctx, linkCommand, nil)
	if err != nil {
		return err
	}

	values := statusValues(output)

	var text bytes.Buffer

	table := tabwriter.NewWriter(&text, 0, 0, 2, ' ', 0) //nolint:mnd // Two spaces between columns.
	found := false

	for _, field := range linkFields() {
		value := pick(values, field.keys)
		found = found || value != "" && slices.Contains(wireless(), field.label)
		_, err = fmt.Fprintf(table, "%s\t%s\n", field.label, withUnit(value, field.unit))

		if err == nil && field.label == labelNoise {
			_, err = fmt.Fprintf(table, "signal to noise\t%s\n", margin(values))
		}

		if err != nil {
			return fmt.Errorf("link: %w", err)
		}
	}

	if !found {
		return fmt.Errorf("%w: mca-status gave no wireless status: %q", errUnexpected, strings.TrimSpace(output))
	}

	_, err = fmt.Fprintf(table, "capacity\t%s\nchains\t%s\n", matching(values, "capacity"), matching(values, "chain"))
	if err == nil {
		err = table.Flush()
	}

	if err != nil {
		return fmt.Errorf("link: %w", err)
	}

	data := text.Bytes()
	if h.req.Args.Bool("raw") {
		data = append(data, "\nmca-status:\n"+strings.TrimRight(output, "\n")+"\n"...)
	}

	_, err = h.req.Write(data)

	return err
}

// statusValues reads the key=value pairs of mca-status; the first of each key wins.
func statusValues(output string) map[string]string {
	values := map[string]string{}

	for line := range strings.Lines(output) {
		line = strings.TrimRight(line, "\r\n")

		pairs := []string{line}
		// Only the device line packs several pairs; a value of another line may hold a comma.
		if strings.Count(line, "=") > 1 {
			pairs = strings.Split(line, ",")
		}

		for _, pair := range pairs {
			key, value, ok := strings.Cut(pair, "=")
			if _, seen := values[key]; ok && !seen && key != "" {
				values[key] = strings.TrimSpace(value)
			}
		}
	}

	return values
}

func pick(values map[string]string, keys []string) string {
	for _, key := range keys {
		if value := values[key]; value != "" {
			return value
		}
	}

	return ""
}

// withUnit adds unit to a bare number; a value that carries its own unit, or none, stays as it is.
func withUnit(value, unit string) string {
	if value == "" {
		return "-"
	}

	_, err := strconv.ParseFloat(value, 64)
	if err != nil || unit == "" {
		return value
	}

	return value + " " + unit
}

// margin is the signal above the noise floor, in dB, when mca-status gives both as numbers.
func margin(values map[string]string) string {
	signal, signalErr := strconv.Atoi(pick(values, signalKeys()))
	noise, noiseErr := strconv.Atoi(pick(values, noiseKeys()))

	if signalErr != nil || noiseErr != nil {
		return "-"
	}

	return strconv.Itoa(signal-noise) + " dB"
}

// matching lists the pairs whose key holds part, in key order: firmware versions name the airMAX capacity
// and the chains differently, and some give one key per chain.
func matching(values map[string]string, part string) string {
	var pairs []string

	for key, value := range values {
		if strings.Contains(strings.ToLower(key), part) && value != "" {
			pairs = append(pairs, key+"="+value)
		}
	}

	if len(pairs) == 0 {
		return "-"
	}

	slices.Sort(pairs)

	return strings.Join(pairs, ", ")
}

// check logs in by SSH and runs true: the console of airOS is its SSH; netbrida does not log in to its web.
func (h *host) check(ctx context.Context) error {
	via, err := uniform.CheckVia(h.req, uniform.ViaConsole)
	if err != nil {
		return err
	}

	if via != uniform.ViaConsole {
		return uniform.NoCheck(h.req, via)
	}

	// A connection an earlier call left proves nothing about the password.
	h.req.Release(ctx)

	_, err = h.run(ctx, "true", nil)
	if err != nil {
		return err
	}

	h.req.Printf("%s (%s): console login as %s accepted (SSH)", h.req.Name, h.req.Family, h.req.User())

	return nil
}
