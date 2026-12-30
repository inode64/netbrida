package phone

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/secret"
	"github.com/inode64/netbrida/internal/transport/sipclient"
)

const testAddress = "192.0.2.50"

// userAgent is the header phones name themselves in.
const userAgent = "user-agent"

// agents are how real phones name themselves in their answer to OPTIONS, their MAC addresses aside.
func agents() map[string][3]string {
	return map[string][3]string{
		// agent: model, firmware, family.
		"Yealink SIP-T42U 108.86.0.70":                {"Yealink SIP-T42U", "108.86.0.70", Yealink},
		"Yealink SIP-T27G 69.84.0.15":                 {"Yealink SIP-T27G", "69.84.0.15", Yealink},
		"Grandstream HT812 1.0.3.7":                   {"Grandstream HT812", "1.0.3.7", Grandstream},
		"Panasonic-KX-HDV230NE/08.101 (00005e005301)": {"Panasonic KX-HDV230NE", "08.101", Panasonic},
		"snom320/8.7.3.25":                            {"snom320", "8.7.3.25", SIP},
		"Asterisk PBX 13.38.3":                        {"Asterisk PBX", "13.38.3", SIP},
		"MicroSIP":                                    {"MicroSIP", "", SIP},
		"Fanvil X301 2.12.4.5 00005e005302":           {"Fanvil X301", "2.12.4.5", SIP},
		"Gigaset N670 IP PRO/83.V2.57.0+build.2a99776;00005E005303": {
			"Gigaset N670 IP PRO", "83.V2.57.0+build.2a99776", SIP,
		},
		"TA100 44.19.0.30": {"TA100", "44.19.0.30", SIP},
		"Yeastar P550":     {"Yeastar P550", "", SIP},
		"00005e005304":     {"00005e005304", "", SIP},
		"":                 {"", "", SIP},
	}
}

func TestProductAndFamily(t *testing.T) {
	t.Parallel()

	for agent, want := range agents() {
		model, firmware := product(agent)
		if model != want[0] || firmware != want[1] {
			t.Errorf("product(%q) = %q, %q; want %q, %q", agent, model, firmware, want[0], want[1])
		}

		if family := familyOf(agent); family != want[2] {
			t.Errorf("familyOf(%q) = %q; want %q", agent, family, want[2])
		}
	}
}

// answering answers OPTIONS sent to testAddress on port with headers, and fails anything else.
func answering(t *testing.T, port string, status int, headers map[string]string) *phones {
	t.Helper()

	return answeringTo(t, "", port, status, headers)
}

// answeringTo is answering for a phone that answers only to user.
func answeringTo(t *testing.T, user, port string, status int, headers map[string]string) *phones {
	t.Helper()

	return &phones{options: func(_ context.Context, host, asked, to string) (*sipclient.Answer, error) {
		if host != testAddress || asked != port || to != user {
			return nil, sipclient.ErrNoAnswer
		}

		return &sipclient.Answer{
			Headers: headers, Reason: "OK", Local: "192.0.2.1:40000", Took: 2340 * time.Microsecond, Status: status,
			Sent: 2,
		}, nil
	}, open: nil, bounce: nil}
}

// run runs the function name of tested on a phone whose address carries the port of its web.
func run(t *testing.T, tested *phones, name string, args map[string]any) (string, error) {
	t.Helper()

	return runOn(t, tested, "", name, args)
}

// runOn runs the function name of tested on a phone whose entry adds settings, YAML indented by four spaces.
func runOn(t *testing.T, tested *phones, settings, name string, args map[string]any) (string, error) {
	t.Helper()

	cfg, err := config.Parse([]byte("devices:\n  phone1:\n    address: " + testAddress + ":8443\n    type: phone\n" +
		"    family: yealink\n" + settings))
	if err != nil {
		t.Fatal(err)
	}

	values := action.NewArgs()
	for key, value := range args {
		values.Set(key, value)
	}

	var out bytes.Buffer

	req := action.NewRequest(cfg, "phone1", cfg.Devices["phone1"], values, secret.NewMasker(&out))

	for _, spec := range tested.specs() {
		if spec.Name == name {
			err = spec.Run(t.Context(), req)

			return out.String(), err
		}
	}

	t.Fatalf("no function %s", name)

	return "", nil
}

func TestUptime(t *testing.T) {
	t.Parallel()

	tested := answering(t, sipclient.Port, 200, map[string]string{userAgent: "Yealink SIP-T42U 108.86.0.70"})

	output, err := run(t, tested, "uptime", nil)
	if err != nil {
		t.Fatal(err)
	}

	if want := "model: Yealink SIP-T42U\nfirmware: 108.86.0.70\n"; output != want {
		t.Errorf("uptime = %q; want %q", output, want)
	}

	_, err = run(t, answering(t, sipclient.Port, 200, map[string]string{}), "uptime", nil)
	if !errors.Is(err, errAnonymous) {
		t.Errorf("uptime of a phone without User-Agent: %v; want %v", err, errAnonymous)
	}
}

func TestSIPOptions(t *testing.T) {
	t.Parallel()

	tested := answering(t, "5062", 403, map[string]string{
		"server": "Panasonic-KX-HDV230NE/08.101 (00005e005301)", "allow": "INVITE, OPTIONS", "via": "SIP/2.0/UDP",
	})

	output, err := run(t, tested, "sip-options", map[string]any{paramPort: 5062})
	if err != nil {
		t.Fatal(err)
	}

	want := "phone1: 403 OK in 2.3ms (2 requests from 192.0.2.1:40000 to port 5062)\n" +
		"  server: Panasonic-KX-HDV230NE/08.101 (00005e005301)\n  allow: INVITE, OPTIONS\n"
	if output != want {
		t.Errorf("sip-options = %q; want %q", output, want)
	}

	for _, port := range []int{0, 65536} {
		_, err = run(t, tested, "sip-options", map[string]any{paramPort: port})
		if !errors.Is(err, action.ErrArguments) {
			t.Errorf("sip-options on port %d: %v; want %v", port, err, action.ErrArguments)
		}
	}

	_, err = run(t, tested, "sip-options", nil)
	if !errors.Is(err, sipclient.ErrNoAnswer) {
		t.Errorf("sip-options on port 5060 of a phone that listens on 5062: %v", err)
	}
}

// A phone whose provisioning moved its SIP port is asked there by every function but an explicit --port.
func TestSIPPortOfThePhone(t *testing.T) {
	t.Parallel()

	tested := answering(t, "5066", 200, map[string]string{userAgent: "Fanvil X301G 2.12.4.1 00005e005302"})

	output, err := runOn(t, tested, "    sip: {port: 5066}\n", "uptime", nil)
	if err != nil {
		t.Fatal(err)
	}

	if want := "model: Fanvil X301G\nfirmware: 2.12.4.1\n"; output != want {
		t.Errorf("uptime = %q; want %q", output, want)
	}

	output, err = runOn(t, tested, "    sip: {port: 5066}\n", "sip-options", nil)
	if err != nil || !strings.Contains(output, "to port 5066)") {
		t.Errorf("sip-options = %q, %v; want port 5066", output, err)
	}

	_, err = runOn(t, tested, "    sip: {port: 5066}\n", "sip-options", map[string]any{paramPort: 5060})
	if !errors.Is(err, sipclient.ErrNoAnswer) {
		t.Errorf("sip-options --port 5060 of a phone on 5066: %v; want %v", err, sipclient.ErrNoAnswer)
	}

	cfg, err := config.Parse([]byte("devices:\n  phone1:\n    address: " + testAddress + "\n    type: phone\n" +
		"    sip: {port: 5066}\n"))
	if err != nil {
		t.Fatal(err)
	}

	device, err := cfg.Device("phone1")
	if err != nil {
		t.Fatal(err)
	}

	family, err := tested.resolve(t.Context(), cfg, "phone1", device)
	if err != nil || family != SIP {
		t.Errorf("resolve = %q, %v; want %q", family, err, SIP)
	}
}

// A Yealink SIP-T42U with firmware 108.87.0.20 answers only to the user of its account, which every function gives.
func TestSIPUserOfThePhone(t *testing.T) {
	t.Parallel()

	const settings = "    sip: {user: \"100\"}\n"

	tested := answeringTo(t, "100", sipclient.Port, 200, map[string]string{userAgent: "Yealink SIP-T42U 108.87.0.20"})

	for _, name := range []string{"uptime", "sip-options"} {
		output, err := runOn(t, tested, settings, name, nil)
		if err != nil || !strings.Contains(output, "108.87.0.20") {
			t.Errorf("%s = %q, %v; want the firmware", name, output, err)
		}

		_, err = run(t, tested, name, nil)
		if !errors.Is(err, sipclient.ErrNoAnswer) {
			t.Errorf("%s without the user: %v; want %v", name, err, sipclient.ErrNoAnswer)
		}
	}

	cfg, err := config.Parse(
		[]byte("devices:\n  phone1:\n    address: " + testAddress + "\n    type: phone\n" + settings),
	)
	if err != nil {
		t.Fatal(err)
	}

	device, err := cfg.Device("phone1")
	if err != nil {
		t.Fatal(err)
	}

	family, err := tested.resolve(t.Context(), cfg, "phone1", device)
	if err != nil || family != Yealink {
		t.Errorf("resolve = %q, %v; want %q", family, err, Yealink)
	}
}

func TestResolve(t *testing.T) {
	t.Parallel()

	tested := answering(t, sipclient.Port, 200, map[string]string{userAgent: "Grandstream HT812 1.0.3.7"})

	cfg, err := config.Parse([]byte("devices:\n  phone1:\n    address: " + testAddress + "\n    type: phone\n"))
	if err != nil {
		t.Fatal(err)
	}

	device, err := cfg.Device("phone1")
	if err != nil {
		t.Fatal(err)
	}

	family, err := tested.resolve(t.Context(), cfg, "phone1", device)
	if err != nil || family != Grandstream {
		t.Errorf("resolve = %q, %v; want %q", family, err, Grandstream)
	}

	device.Address = "192.0.2.51"

	_, err = tested.resolve(t.Context(), cfg, "phone1", device)
	if !errors.Is(err, sipclient.ErrNoAnswer) {
		t.Errorf("resolve of a phone that does not answer: %v", err)
	}
}
