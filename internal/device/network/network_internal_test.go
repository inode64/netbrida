package network

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/synctest"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/secret"
	"github.com/inode64/netbrida/internal/transport/snmpclient"
	"github.com/inode64/netbrida/internal/transport/snmpclient/snmpfake"
)

// firstHost is a documentation address used across tests.
const firstHost = "192.0.2.1"

// The next index already waits for a worker when the run ends during a visit that takes long.
func TestForEachVisitsNothingAfterTheRunEnds(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())

		var visited []int

		forEach(ctx, 3, 1, func(index int) {
			visited = append(visited, index)

			synctest.Wait()
			cancel()
		})

		if !slices.Equal(visited, []int{0}) {
			t.Fatalf("visited %v; want only the first, during which the run ended", visited)
		}
	})
}

func TestAddressesExpandsAndBoundsNetworks(t *testing.T) {
	t.Parallel()

	list, err := addresses([]string{"192.0.2.0/30", "192.0.2.5/31", "192.0.2.9", firstHost})
	if err != nil {
		t.Fatal(err)
	}

	got := make([]string, 0, len(list))
	for _, address := range list {
		got = append(got, address.String())
	}

	want := []string{firstHost, "192.0.2.2", "192.0.2.4", "192.0.2.5", "192.0.2.9"}
	if !slices.Equal(got, want) {
		t.Fatalf("addresses() = %v; want %v", got, want)
	}

	// Networks larger than a /24 come from 198.18.0.0/15, reserved for benchmarks (RFC 2544); nothing is sent.
	full, err := addresses([]string{"198.18.0.0/22"})
	if err != nil || len(full) != 1022 {
		t.Fatalf("a /22 gives %d addresses, %v; want 1022", len(full), err)
	}

	for _, bad := range [][]string{
		{"198.18.0.0/21"},
		{"2001:db8::/64"},
		{"bogus"},
		{"192.0.2.0/33"},
		{"198.18.0.0/22", "198.18.4.0/22", "198.18.8.0/22", "198.18.12.0/22", "198.18.16.0/22"},
	} {
		_, err = addresses(bad)
		if !errors.Is(err, action.ErrArguments) {
			t.Errorf("addresses(%q) error = %v; want ErrArguments", bad, err)
		}
	}
}

func TestFromNetSNMPBuildsSortedSnmprec(t *testing.T) {
	t.Parallel()

	walk := []string{
		`.1.3.6.1.2.1.2.2.1.10.1 = Counter32: 12345`,
		`.1.3.6.1.2.1.1.1.0 = STRING: "Switch model X`,
		`firmware 1.0"`,
		`.1.3.6.1.2.1.1.2.0 = OID: .1.3.6.1.4.1.99999.1`,
		`.1.3.6.1.2.1.1.3.0 = 4200`,
		`.1.3.6.1.2.1.1.4.0 = ""`,
		`.1.3.6.1.2.1.1.5.0 = STRING: "a|b"`,
		`.1.3.6.1.2.1.2.2.1.2.1 = STRING: "port 1"`,
		`.1.3.6.1.2.1.2.2.1.6.1 = Hex-STRING: 00 1A 2B`,
		`3C 4D 5E`,
		`.1.3.6.1.2.1.4.20.1.1.192.0.2.10 = IpAddress: 192.0.2.10`,
		`.1.3.6.1.2.1.31.1.1.1.6.1 = Counter64: 1099511627776`,
		`.1.3.6.1.2.1.99.1.1.1.1.1 = INTEGER: 8`,
		`.1.3.6.1.2.1.99.1.1.1.4.1 = Gauge32: 31`,
		`.1.3.6.1.2.1.99.1.1.1.5.1 = No Such Object available on this agent at this OID`,
		`.1.3.6.1.2.1.100 = No more variables left in this MIB View (It is past the end of the MIB tree)`,
	}

	want := strings.Join([]string{
		"1.3.6.1.2.1.1.1.0|4x|537769746368206d6f64656c20580a6669726d7761726520312e30",
		"1.3.6.1.2.1.1.2.0|6|1.3.6.1.4.1.99999.1",
		"1.3.6.1.2.1.1.3.0|67|4200",
		"1.3.6.1.2.1.1.4.0|4|",
		"1.3.6.1.2.1.1.5.0|4x|617c62",
		"1.3.6.1.2.1.2.2.1.2.1|4|port 1",
		"1.3.6.1.2.1.2.2.1.6.1|4x|001a2b3c4d5e",
		"1.3.6.1.2.1.2.2.1.10.1|65|12345",
		"1.3.6.1.2.1.4.20.1.1.192.0.2.10|64|192.0.2.10",
		"1.3.6.1.2.1.31.1.1.1.6.1|70|1099511627776",
		"1.3.6.1.2.1.99.1.1.1.1.1|2|8",
		"1.3.6.1.2.1.99.1.1.1.4.1|66|31",
	}, "\n") + "\n"

	got := fromNetSNMP(walk)
	if got != want {
		t.Fatalf("fromNetSNMP() =\n%s\nwant\n%s", got, want)
	}
}

// A private name only in a hexadecimal value, as an alias with an accent or a line break is stored, and in
// another case than the replace pair, still counts.
func TestSanitizeRefusesPrivateDataInHexadecimalValues(t *testing.T) {
	t.Parallel()

	hidden, err := parseRules([]byte(`{"replace": [["Customer", "Example"]], "forbid": ["customer"]}`))
	if err != nil {
		t.Fatal(err)
	}

	_, _, err = sanitize([]string{
		"1.3.6.1.2.1.2.2.1.2.1|4x|" + hex.EncodeToString([]byte("uplink to customer\n")),
	}, hidden)
	if !errors.Is(err, ErrPrivate) {
		t.Fatalf("sanitize() with the name left in a hexadecimal value error = %v; want ErrPrivate", err)
	}
}

func TestSanitizeNormalizesInputOIDsBeforeApplyingRules(t *testing.T) {
	t.Parallel()

	for _, keep := range []string{"", `"keep": [".1.3.6.1.2.1"],`} {
		parsed, err := parseRules([]byte(`{` + keep + `
			"drop": [".1.3.6.1.2.1.4.22"],
			"set": {".1.3.6.1.2.1.1.5.0": "switch"}}`))
		if err != nil {
			t.Fatal(err)
		}

		text, count, err := sanitize([]string{
			".1.3.6.1.2.1.1.5.0|4|private-name",
			".1.3.6.1.2.1.4.22.1.2.1.192.0.2.10|4x|001a2b000001",
		}, parsed)
		if err != nil || count != 1 || text != "1.3.6.1.2.1.1.5.0|4|switch\n" {
			t.Fatalf("rules with %q kept %d lines, %v:\n%s", keep, count, err, text)
		}
	}
}

func TestSanitizeRejectsInvalidInputOIDs(t *testing.T) {
	t.Parallel()

	parsed, err := parseRules([]byte(`{}`))
	if err != nil {
		t.Fatal(err)
	}

	for _, oid := range []string{"..1.3.6", "sysName.0", "1.3..6"} {
		text, count, err := sanitize([]string{oid + "|4|private-name"}, parsed)
		if !errors.Is(err, action.ErrArguments) || text != "" || count != 0 {
			t.Errorf("invalid OID %q produced %q, %d, %v", oid, text, count, err)
		}
	}
}

func TestSanitizeAppliesRulesAndRefusesPrivateData(t *testing.T) {
	t.Parallel()

	lines := []string{
		"1.3.6.1.2.1.1.5.0|4|sw-customer-01",
		"1.3.6.1.2.1.1.6.0|4|Customer HQ",
		"1.3.6.1.2.1.2.2.1.6.1|4x|001a2b3c4d5e",
		"1.3.6.1.2.1.2.2.1.2.1|4x|" + "437573746f6d6572",
		"1.3.6.1.2.1.4.22.1.2.1.192.0.2.10|4x|001a2b000001",
		"1.3.6.1.2.1.4.20.1.1.192.0.2.10|64|192.0.2.10",
		"1.3.6.1.4.1.99999.1|4|x",
	}

	parsed, err := parseRules([]byte(`{
		"keep": [".1.3.6.1.2.1"], "drop": ["1.3.6.1.2.1.4.22"],
		"replace": [["Customer", "Example"], ["192.0.2.10", "192.0.2.1"], ["hex:001a2b3c", "hex:00000000"]],
		"set": {".1.3.6.1.2.1.1.5.0": "switch"}, "forbid": ["customer"]}`))
	if err != nil {
		t.Fatal(err)
	}

	text, count, err := sanitize(lines, parsed)
	if err != nil {
		t.Fatal(err)
	}

	want := strings.Join([]string{
		"1.3.6.1.2.1.1.5.0|4|switch",
		"1.3.6.1.2.1.1.6.0|4|Example HQ",
		"1.3.6.1.2.1.2.2.1.2.1|4x|4578616d706c65",
		"1.3.6.1.2.1.2.2.1.6.1|4x|000000004d5e",
		"1.3.6.1.2.1.4.20.1.1.192.0.2.1|64|192.0.2.1",
	}, "\n") + "\n"
	if text != want || count != 5 {
		t.Fatalf("sanitize() = %d lines\n%s\nwant\n%s", count, text, want)
	}

	parsed.Set = map[string]string{}

	_, _, err = sanitize(lines, parsed)
	if !errors.Is(err, ErrPrivate) {
		t.Fatalf("sanitize() with the name left error = %v; want ErrPrivate", err)
	}

	everything, err := parseRules([]byte(`{}`))
	if err != nil {
		t.Fatal(err)
	}

	_, count, err = sanitize(lines, everything)
	if err != nil || count != len(lines) {
		t.Fatalf("rules without keep kept %d of %d lines, %v", count, len(lines), err)
	}

	_, err = parseRules([]byte(`{"kepp": []}`))
	if !errors.Is(err, action.ErrArguments) {
		t.Fatalf("parseRules() with a typo error = %v; want ErrArguments", err)
	}
}

func TestRulesRequireOneCompleteJSONDocument(t *testing.T) {
	t.Parallel()

	for _, tail := range []string{`{"forbid":["customer"]}`, `null`, `[]`, `broken`} {
		_, err := parseRules([]byte("{}\n" + tail))
		if !errors.Is(err, action.ErrArguments) {
			t.Errorf("rules followed by %q: %v; want ErrArguments", tail, err)
		}
	}

	_, err := parseRules([]byte("{}\n\t "))
	if err != nil {
		t.Fatalf("rules followed by whitespace: %v", err)
	}
}

func index() oidIndex {
	return parseIndex([]string{
		`"system"	"1.3.6.1.2.1.1"`, `"sysDescr"	"1.3.6.1.2.1.1.1"`, `"sysName"	"1.3.6.1.2.1.1.5"`,
		`"vendorTable"	"1.3.6.1.4.1.99999.1.2"`, `"vendorEntry"	"1.3.6.1.4.1.99999.1.2.1"`,
		`"vendorTemp"	"1.3.6.1.4.1.99999.1.2.1.3"`, `"vendorFan"	"1.3.6.1.4.1.99999.1.2.1.4"`,
		`"vendorPsu"	"1.3.6.1.4.1.99999.1.2.1.5"`, `"vendor"	"1.3.6.1.4.1.99999"`,
	})
}

func TestGapUsedListsUnreadObjects(t *testing.T) {
	t.Parallel()

	walk := walkValues([]string{
		"1.3.6.1.2.1.1.1.0|4|Switch", "1.3.6.1.2.1.1.5.0|4|sw",
		"1.3.6.1.4.1.99999.1.2.1.3.1|2|41", "1.3.6.1.4.1.99999.1.2.1.3.2|2|0",
		".1.3.6.1.4.1.99999.1.2.1.4.1|3200", "1.3.6.1.4.1.99999.7.1|2|5",
	})

	got := gapUsed(index(), walk, []string{"1.3.6.1.2.1.1.1.0", ".1.3.6.1.2.1.1.5.0"})
	want := []string{
		"6 OIDs published, 2 read by the poller, 3 objects unread",
		"  [?]",
		"    vendor [1] = 5",
		"  [vendorEntry]",
		"    vendorTemp [2] = 41",
		"    vendorFan [1] = 3200",
	}

	if !slices.Equal(got, want) {
		t.Fatalf("gapUsed() =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestGapDefinitionsListsUnmentionedObjects(t *testing.T) {
	t.Parallel()

	walk := []string{
		"1.3.6.1.4.1.99999.1.2.1.3.1|2|41", "1.3.6.1.4.1.99999.1.2.1.4.1|2|3200",
		"1.3.6.1.4.1.99999.1.2.1.5.1|2|0", "1.3.6.1.4.1.99999.9.9.1.0|2|7", "1.3.6.1.4.1.99999.9.9.1.1|2|8",
		"1.3.6.1.4.1.999990.1.2.1.3.1|2|1", "1.3.6.1.2.1.1.5.0|4|sw",
	}
	definitions := "oid: .1.3.6.1.4.1.99999.1.2.1.3\nsensor: vendorFanSpeed\n"

	got := gapDefinitions(index(), walk, ".1.3.6.1.4.1.99999", definitions)
	want := []string{
		"  [vendorTable]",
		"    vendorFan [1] = 3200",
		"    vendorPsu [1] (empty/0)",
		"  ?1.3.6.1.4.1.99999.9.9.1 (no MIB) [2]",
	}

	if !slices.Equal(got, want) {
		t.Fatalf("gapDefinitions() =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}

	got = gapDefinitions(index(), walk, "1.3.6.1.4.1.99999", definitions+"uses vendorEntry\n")
	if len(got) != 1 || !strings.HasPrefix(got[0], "  ?") {
		t.Fatalf("a mentioned table still lists its columns: %q", got)
	}
}

func TestProbeAndParseMatch(t *testing.T) {
	t.Parallel()

	inquiry := probe()
	if !strings.Contains(string(inquiry), "<Types>inquiry</Types>") ||
		!sadpUUID().Match(inquiry) {
		t.Fatalf("probe() = %s", inquiry)
	}

	_, isMatch := parseMatch(inquiry, "192.0.2.254", "192.0.2.254")
	if isMatch {
		t.Fatal("an inquiry was taken for an answer")
	}

	answer := `<?xml version="1.0" encoding="UTF-8"?><ProbeMatch><Uuid>X</Uuid><Types>inquiry</Types>` +
		`<DeviceType>139</DeviceType><DeviceDescription>DS-2CD0000</DeviceDescription>` +
		`<DeviceSN>DS-2CD0000-I20200101AAWR000000000000000000000</DeviceSN><MAC>c0-56-e3-00-00-01</MAC>` +
		`<IPv4Address>192.0.2.64</IPv4Address><SoftwareVersion>V5.5.0build 170725</SoftwareVersion>` +
		`<DSPVersion>V7.3 build 170718</DSPVersion><Activated>true</Activated></ProbeMatch>`

	device, isMatch := parseMatch([]byte(answer), "192.0.2.254", "192.0.2.64")
	if !isMatch || device.key() != "c0-56-e3-00-00-01" {
		t.Fatalf("parseMatch() = %+v, %v", device, isMatch)
	}

	want := "192.0.2.254 | 192.0.2.64 | c0-56-e3-00-00-01 | DS-2CD0000 | 139 | V5.5.0build 170725 | " +
		"V7.3 build 170718 | true | DS-2CD0000-I20200101AAWR0000000000000000"
	if device.line() != want {
		t.Fatalf("line() = %q; want %q", device.line(), want)
	}
}

// Fixture values several tests share.
const (
	testBMCFamily  = "supermicro"
	testBMCAddress = "192.0.2.24"
	testSwitchA    = "sw-a"
)

// testCommunity is the community the fake agents answer to.
const testCommunity = "fixture-ro"

// walkedHost is an agent of fake.
const walkedHost = "192.0.2.12"

func fake() *functions {
	agents := map[string]*snmpfake.Agent{
		"192.0.2.10": {Variables: []snmpclient.Variable{
			{OID: "1.3.6.1.2.1.1.1.0", Type: snmpclient.TagHexString, Value: "53770a31"},
			{OID: "1.3.6.1.2.1.1.2.0", Type: snmpclient.TagOID, Value: "1.3.6.1.4.1.99999.1"},
			{OID: strings.TrimPrefix(sysName, "."), Type: snmpclient.TagString, Value: testSwitchA},
		}},
		walkedHost: {Variables: []snmpclient.Variable{
			{OID: strings.TrimPrefix(sysName, "."), Type: snmpclient.TagString, Value: "sw-b"},
			{OID: "1.3.6.1.2.1.2.2.1.10.1", Type: "65", Value: "5"},
			{OID: "1.3.6.1.2.1.2.2.1.2.1", Type: snmpclient.TagString, Value: "port 1"},
		}},
	}

	return &functions{
		knock:   nil,
		dhcp:    nil,
		dns:     nil,
		poison:  nil,
		ipv6:    nil,
		hostKey: nil, certificate: nil, redirects: nil, sip: nil,
		connect: answering(agents), probe: func(context.Context, string, string) bool { return false },
		arp: "", vendorFiles: nil, own: nil, now: nil, wait: nil, sys: "", listen: nil,
		leaseFiles: nil,
	}
}

// answering connects to the agent agents hold for a host when asked with the test community, and to a silent
// agent otherwise.
func answering(agents map[string]*snmpfake.Agent) func(string, *snmpclient.Options) snmpclient.Agent {
	return func(host string, options *snmpclient.Options) snmpclient.Agent {
		if options.Community != testCommunity || agents[host] == nil {
			return snmpfake.Silent()
		}

		return agents[host]
	}
}

// invoke runs call on a catalog of kinds and specs, and returns what it printed.
func invoke(t *testing.T, kinds []action.Kind, specs []*action.Spec, call *action.Invocation) (string, error) {
	t.Helper()

	return invokeIn(t.Context(), t, kinds, specs, call)
}

// invokeIn is invoke with a context the test may end.
func invokeIn(
	ctx context.Context, t *testing.T, kinds []action.Kind, specs []*action.Spec, call *action.Invocation,
) (string, error) {
	t.Helper()

	catalog, err := action.NewCatalog(kinds, specs)
	if err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer

	call.Out = &out

	err = catalog.Run(ctx, call)

	return out.String(), err
}

// testArgs are the arguments of a run, by name.
func testArgs(args map[string]any) action.Args {
	values := action.NewArgs()
	for name, value := range args {
		values.Set(name, value)
	}

	return values
}

func request(t *testing.T, args map[string]any) (*action.Request, *bytes.Buffer) {
	t.Helper()

	cfg := new(config.Config)
	cfg.Global.SNMP.Community = testCommunity
	cfg.Global.Backups = t.TempDir()

	var out bytes.Buffer

	return action.NewRequest(cfg, "", nil, testArgs(args), secret.NewMasker(&out)), &out
}

func run(t *testing.T, req *action.Request, out *bytes.Buffer, function func(context.Context, *action.Request) error) (
	string, error,
) {
	t.Helper()

	err := function(t.Context(), req)

	flushErr := req.Masker.Flush()
	if flushErr != nil {
		t.Fatal(flushErr)
	}

	return out.String(), err
}

func TestSweepShowsAgentsThatAnswer(t *testing.T) {
	t.Parallel()

	req, out := request(t, map[string]any{paramNetworks: []string{"192.0.2.8/29"}, "concurrency": 3})

	output, err := run(t, req, out, fake().sweep)
	if err != nil {
		t.Fatal(err)
	}

	want := "192.0.2.10|.1.3.6.1.4.1.99999.1|sw-a|Sw 1\n192.0.2.12||sw-b|\n2 of 6 addresses answered\n"
	if output != want {
		t.Fatalf("sweep output = %q; want %q", output, want)
	}

	req, out = request(t, map[string]any{paramNetworks: []string{"192.0.2.8/29"}})
	req.Config.Global.SNMP.Community = ""

	_, err = run(t, req, out, fake().sweep)
	if !errors.Is(err, action.ErrNoCommunity) {
		t.Fatalf("sweep without community error = %v", err)
	}
}

func TestWalkSavesSnmprecOnce(t *testing.T) {
	t.Parallel()

	req, out := request(t, map[string]any{
		"host": walkedHost, "oids": []string{".1.3.6.1.2.1.2", "1.3.6.1.2.1.1"}, "file": "sw-b.snmprec",
	})

	output, err := run(t, req, out, fake().walk)
	if err != nil {
		t.Fatal(err)
	}

	path := filepath.Join(req.Backups(), "sw-b.snmprec")
	if !strings.Contains(output, "3 OIDs -> "+path) {
		t.Fatalf("walk output = %q", output)
	}

	data, err := os.ReadFile(path) //nolint:gosec // The test's own directory.
	if err != nil {
		t.Fatal(err)
	}

	want := "1.3.6.1.2.1.1.5.0|4|sw-b\n1.3.6.1.2.1.2.2.1.2.1|4|port 1\n1.3.6.1.2.1.2.2.1.10.1|65|5\n"
	if string(data) != want {
		t.Fatalf("snmprec = %q; want %q", data, want)
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}

	if info.Mode().Perm() != 0o600 {
		t.Fatalf("snmprec mode = %v; want 0600", info.Mode().Perm())
	}

	_, err = run(t, req, out, fake().walk)
	if !errors.Is(err, action.ErrArguments) {
		t.Fatalf("a second walk into the same file error = %v; want ErrArguments", err)
	}

	req, out = request(t, map[string]any{"host": "192.0.2.99", "oids": []string{".1.3.6.1.2.1.1"}})

	_, err = run(t, req, out, fake().walk)
	if !errors.Is(err, snmpfake.ErrTimeout) {
		t.Fatalf("walk of a silent agent error = %v; want the timeout", err)
	}
}

// The lines go to a file or to snmpsim as they are: a summary among them is one more line that is no object.
func TestWalkPrintsOnlySnmprecLines(t *testing.T) {
	t.Parallel()

	req, out := request(t, map[string]any{
		paramHost: walkedHost, paramOIDs: []string{"1.3.6.1.2.1.1"}, paramPrint: true,
	})

	output, err := run(t, req, out, fake().walk)
	if err != nil || output != "1.3.6.1.2.1.1.5.0|4|sw-b\n" {
		t.Fatalf("walk --print = %q, %v", output, err)
	}
}

func TestWalkTargetValidation(t *testing.T) {
	t.Parallel()

	for value, want := range map[string]uint16{firstHost: 0, firstHost + ":1161": 1161, "agent.example": 0} {
		_, port, err := target(value)
		if err != nil || port != want {
			t.Errorf("target(%q) = %d, %v; want %d", value, port, err, want)
		}
	}

	for _, bad := range []string{firstHost + ":0", "a b", "-x", firstHost + ":99999"} {
		_, _, err := target(bad)
		if !errors.Is(err, action.ErrArguments) {
			t.Errorf("target(%q) error = %v; want ErrArguments", bad, err)
		}
	}

	_, err := checkOID("1.3.6.x")
	if !errors.Is(err, action.ErrArguments) {
		t.Fatalf("checkOID() error = %v", err)
	}
}

func sadpUUID() *regexp.Regexp {
	return regexp.MustCompile(`<Uuid>[0-9A-F]{8}-[0-9A-F]{4}-4[0-9A-F]{3}-[89AB][0-9A-F]{3}-[0-9A-F]{12}</Uuid>`)
}

// Walks write hexadecimal in lower case; rules and other tools may not.
func TestSanitizeTakesHexadecimalInAnyCase(t *testing.T) {
	t.Parallel()

	parsed, err := parseRules([]byte(`{"replace": [["hex:00005E005301", "hex:00005E005399"]]}`))
	if err != nil {
		t.Fatal(err)
	}

	for _, value := range []string{"00005e005301", "00005E005301"} {
		text, _, err := sanitize([]string{"1.3.6.1.2.1.2.2.1.6.1|4x|" + value}, parsed)
		if err != nil || text != "1.3.6.1.2.1.2.2.1.6.1|4x|00005e005399\n" {
			t.Errorf("sanitize(%s) = %q, %v", value, text, err)
		}
	}
}

// A walk keeps a text with an accent in hexadecimal, and what set gives for it must stay so.
func TestSanitizeSetsHexadecimalValues(t *testing.T) {
	t.Parallel()

	parsed, err := parseRules(
		[]byte(`{"set": {".1.3.6.1.2.1.1.6.0": "Public site", "1.3.6.1.2.1.2.2.1.6.1": "hex:00005E005399"}}`),
	)
	if err != nil {
		t.Fatal(err)
	}

	text, _, err := sanitize([]string{
		"1.3.6.1.2.1.1.6.0|4x|" + hex.EncodeToString([]byte("Málaga")), "1.3.6.1.2.1.2.2.1.6.1|4x|00005e005301",
	}, parsed)

	want := "1.3.6.1.2.1.1.6.0|4x|" + hex.EncodeToString([]byte("Public site")) +
		"\n1.3.6.1.2.1.2.2.1.6.1|4x|00005e005399\n"
	if err != nil || text != want {
		t.Fatalf("sanitize() = %q, %v; want %q", text, err, want)
	}
}

// net-snmp escapes the quotes and backslashes of a text, and prints the number inside an Opaque instead of its bytes.
func TestFromNetSNMPUnescapesTextsAndLeavesOpaqueOut(t *testing.T) {
	t.Parallel()

	got := fromNetSNMP([]string{
		`.1.3.6.1.2.1.1.1.0 = STRING: "Model \"X\" C:\\ Label"`, `.1.3.6.1.4.1.2021.10.1.6.1 = Opaque: Float: 0.220000`,
	})
	if want := `1.3.6.1.2.1.1.1.0|4|Model "X" C:\ Label` + "\n"; got != want {
		t.Fatalf("fromNetSNMP() = %q; want %q", got, want)
	}
}

// A walk may take many minutes, so a file that cannot be written stops it before it starts.
func TestWalkChecksItsFileFirst(t *testing.T) {
	t.Parallel()

	for _, file := range []string{"sw-b.snmprec", "../sw-b.snmprec"} {
		req, out := request(t, map[string]any{
			paramHost: walkedHost, paramOIDs: []string{".1.3.6.1.2.1.2"}, paramFile: file,
		})

		err := os.WriteFile(filepath.Join(req.Backups(), "sw-b.snmprec"), []byte("x"), 0o600)
		if err != nil {
			t.Fatal(err)
		}

		output, err := run(t, req, out, fake().walk)
		if !errors.Is(err, action.ErrArguments) || strings.Contains(output, "OIDs in") {
			t.Errorf("walk into %s = %v\n%s", file, err, output)
		}
	}
}

func TestSADPAsksFromEveryAddressGiven(t *testing.T) {
	t.Parallel()

	const first, second = "192.0.2.10", "198.51.100.10"

	own := addrList(first, second)

	for _, test := range []struct {
		wanted   []string
		want     []netip.Addr
		loopback bool
	}{
		{wanted: nil, loopback: false, want: own[:1]},
		{wanted: nil, loopback: true, want: nil},
		{wanted: []string{second}, loopback: false, want: own[1:]},
		{wanted: []string{second, first}, loopback: true, want: own},
	} {
		if got := pick(own, test.wanted, test.loopback); !slices.Equal(got, test.want) {
			t.Errorf("pick(%q, loopback %v) = %v; want %v", test.wanted, test.loopback, got, test.want)
		}
	}
}

// The bytes 04 85 10 and 50 00 05 e0 hold the digits of "HQ" and of 00005e across them, not the bytes.
func TestSanitizeReplacesWholeBytes(t *testing.T) {
	t.Parallel()

	for value, rule := range map[string]string{"048510": `["HQ", "AB"]`, "500005e001": `["hex:00005e", "hex:000000"]`} {
		parsed, err := parseRules([]byte(`{"replace": [` + rule + `]}`))
		if err != nil {
			t.Fatal(err)
		}

		want := "1.3.6.1.2.1.1.6.0|4x|" + value + "\n"

		text, _, err := sanitize([]string{"1.3.6.1.2.1.1.6.0|4x|" + value}, parsed)
		if err != nil || text != want {
			t.Errorf("sanitize() with %s = %q, %v; want %q", rule, text, err, want)
		}
	}
}

// snmpwalk ends with End of MIB, and with -Cp with how many variables it found.
func TestFromNetSNMPLeavesTheEndOfTheWalkOut(t *testing.T) {
	t.Parallel()

	for _, end := range []string{"End of MIB", "Variables found: 2"} {
		for line, want := range map[string]string{
			`.1.3.6.1.2.1.1.5.0 = STRING: "sw1"`:                      "1.3.6.1.2.1.1.5.0|4|sw1\n",
			`.1.3.6.1.2.1.1.5.0 = STRING: "a \"sw1\""`:                "1.3.6.1.2.1.1.5.0|4|a \"sw1\"\n",
			`.1.3.6.1.2.1.2.2.1.6.1 = Hex-STRING: 00 00 5E 00 53 01 `: "1.3.6.1.2.1.2.2.1.6.1|4x|00005e005301\n",
		} {
			if got := fromNetSNMP([]string{line, end}); got != want {
				t.Errorf("fromNetSNMP(%q, %q) = %q; want %q", line, end, got, want)
			}
		}
	}
}

func TestSweepShowsANameWithAnAccent(t *testing.T) {
	t.Parallel()

	const name = "almacén"

	tested := fake()
	tested.connect = answering(map[string]*snmpfake.Agent{walkedHost: {Variables: []snmpclient.Variable{
		{OID: strings.TrimPrefix(sysName, "."), Type: snmpclient.TagHexString, Value: hex.EncodeToString([]byte(name))},
	}}})

	req, out := request(t, map[string]any{paramNetworks: []string{walkedHost}})

	output, err := run(t, req, out, tested.sweep)
	if err != nil || !strings.Contains(output, walkedHost+"||"+name+"|\n") {
		t.Fatalf("sweep = %q, %v; want the name %s", output, err, name)
	}
}

func TestSanitizeRefusesRulesThatReplaceNothing(t *testing.T) {
	t.Parallel()

	for _, text := range []string{
		`{"replace": [["", ""]]}`, `{"replace": [["hex:", "hex:00"]]}`, `{"replace": [["hex:00:00:5e", "hex:000000"]]}`,
		`{"replace": [["hex:00005e", "hex:00000"]]}`, `{"set": {"1.3.6.1.2.1.1.5.0": "hex:zz"}}`,
	} {
		_, err := parseRules([]byte(text))
		if !errors.Is(err, action.ErrArguments) {
			t.Errorf("parseRules(%s) = %v; want ErrArguments", text, err)
		}
	}
}

// 68x is an opaque value in hexadecimal, as 4x is a text.
func TestSanitizeReadsEveryHexadecimalValue(t *testing.T) {
	t.Parallel()

	line := "1.3.6.1.2.1.2.2.1.6.2|68x|" + hex.EncodeToString([]byte("private"))

	parsed, err := parseRules([]byte(`{"forbid": ["private"]}`))
	if err != nil {
		t.Fatal(err)
	}

	_, _, err = sanitize([]string{line}, parsed)
	if !errors.Is(err, ErrPrivate) {
		t.Errorf("sanitize() with a name in an opaque value = %v; want ErrPrivate", err)
	}

	parsed, err = parseRules([]byte(`{"replace": [["private", "public"]], "forbid": ["private"]}`))
	if err != nil {
		t.Fatal(err)
	}

	text, _, err := sanitize([]string{line}, parsed)
	if err != nil || !strings.HasSuffix(text, "|68x|"+hex.EncodeToString([]byte("public"))+"\n") {
		t.Errorf("sanitize() = %q, %v", text, err)
	}
}
