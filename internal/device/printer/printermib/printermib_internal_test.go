package printermib

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/secret"
	"github.com/inode64/netbrida/internal/transport/snmpclient"
)

const testCommunity = "fixture-ro"

// fakeAgent answers the objects it holds, in OID order for walks, as an SNMP agent does.
type fakeAgent struct {
	variables []snmpclient.Variable
}

func (a *fakeAgent) Get(_ context.Context, oids ...string) ([]snmpclient.Variable, error) {
	var found []snmpclient.Variable

	for _, oid := range oids {
		for _, variable := range a.variables {
			if variable.OID == strings.TrimPrefix(oid, ".") {
				found = append(found, variable)
			}
		}
	}

	return found, nil
}

func (a *fakeAgent) Walk(_ context.Context, root string, _ bool, each func(snmpclient.Variable) error) error {
	for _, variable := range a.variables {
		if strings.HasPrefix(variable.OID, strings.TrimPrefix(root, ".")+".") {
			err := each(variable)
			if err != nil {
				return err
			}
		}
	}

	return nil
}

// agentWith holds values by OID: numbers are integers, 'quoted' values strings and 0x values octets.
func agentWith(values map[string]string) *fakeAgent {
	agent := &fakeAgent{variables: nil}

	for oid, value := range values {
		variable := snmpclient.Variable{OID: strings.TrimPrefix(oid, "."), Type: snmpclient.TagInteger, Value: value}

		switch {
		case strings.HasPrefix(value, "'"):
			variable.Type, variable.Value = snmpclient.TagString, strings.Trim(value, "'")
		case strings.HasPrefix(value, "0x"):
			variable.Type, variable.Value = snmpclient.TagHexString, strings.TrimPrefix(value, "0x")
		}

		agent.variables = append(agent.variables, variable)
	}

	slices.SortFunc(agent.variables, func(a, b snmpclient.Variable) int {
		return slices.Compare(oidNumbers(a.OID), oidNumbers(b.OID))
	})

	return agent
}

func oidNumbers(oid string) []int {
	var numbers []int

	for part := range strings.SplitSeq(oid, ".") {
		number := 0
		for _, digit := range part {
			number = number*10 + int(digit-'0')
		}

		numbers = append(numbers, number)
	}

	return numbers
}

func runStatus(t *testing.T, community string, fake *fakeAgent) (string, error) {
	t.Helper()

	snmp := ""
	if community != "" {
		snmp = "  snmp:\n    community: " + community + "\n"
	}

	cfg, err := config.Parse([]byte("global:\n" + snmp + "devices:\n  imp1:\n    address: 192.0.2.30\n" +
		"    type: printer\n"))
	if err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer

	req := action.NewRequest(cfg, "imp1", cfg.Devices["imp1"], action.NewArgs(), secret.NewMasker(&out))
	monitor := &monitor{connect: func(host string, options *snmpclient.Options) snmpclient.Agent {
		if host != "192.0.2.30" || options.Community != testCommunity {
			t.Errorf("connect(%s, %q)", host, options.Community)
		}

		return fake
	}}

	err = monitor.status(t.Context(), req)

	return out.String(), err
}

// A colour printer with two toners almost empty, a cassette without paper and the alerts a Kyocera keeps.
func TestStatusShowsSuppliesErrorsAndAlerts(t *testing.T) {
	t.Parallel()

	output, err := runStatus(t, testCommunity, agentWith(map[string]string{
		hrPrinterEntry + ".1.1": "3", hrPrinterEntry + ".2.1": "' '",
		hrDeviceDescr + ".1": "'TASKalfa 308ci'", hrDeviceStatus + ".1": "3", prtSerial + ".1": "'XX00000000'",
		prtDisplay + ".2.1.1": "'En reposo...'", prtMarker + ".3.1.1": "7", prtMarker + ".4.1.1": "32734",
		prtInput + ".18.1.2": "'Cassette 1'",
		// Cyan, magenta without description nor level, yellow, black and the waste toner box.
		prtSupplies + ".3.1.1": "1", prtSupplies + ".4.1.1": "3", prtSupplies + ".6.1.1": "'TK-5195C'",
		prtSupplies + ".8.1.1": "7000", prtSupplies + ".9.1.1": "5810",
		prtSupplies + ".3.1.2": "2", prtSupplies + ".4.1.2": "3", prtSupplies + ".6.1.2": "''",
		prtSupplies + ".8.1.2": "-2", prtSupplies + ".9.1.2": "-2",
		prtSupplies + ".3.1.3": "3", prtSupplies + ".4.1.3": "3", prtSupplies + ".6.1.3": "'TK-5195Y'",
		prtSupplies + ".8.1.3": "7000", prtSupplies + ".9.1.3": "350",
		prtSupplies + ".3.1.4": "4", prtSupplies + ".4.1.4": "3", prtSupplies + ".6.1.4": "'TK-5195K'",
		prtSupplies + ".8.1.4": "15000", prtSupplies + ".9.1.4": "7950",
		prtSupplies + ".3.1.5": "0", prtSupplies + ".4.1.5": "4", prtSupplies + ".6.1.5": "'Waste Toner Box'",
		prtSupplies + ".8.1.5": "-2", prtSupplies + ".9.1.5": "-3",
		prtColorants + ".4.1.1": "'cyan'", prtColorants + ".4.1.2": "'magenta'", prtColorants + ".4.1.3": "'yellow'",
		prtColorants + ".4.1.4": "'black'",
		// Toner almost empty on supply 3, power up (informational), paper empty on input 2, the fuser warming
		// up (informational), a critical alert known only by its text and a jam of severity other.
		prtAlerts + ".2.1.2": "5", prtAlerts + ".4.1.2": "11", prtAlerts + ".5.1.2": "3", prtAlerts + ".7.1.2": "1104",
		prtAlerts + ".2.1.4": "4", prtAlerts + ".4.1.4": "5", prtAlerts + ".5.1.4": "1", prtAlerts + ".7.1.4": "503",
		prtAlerts + ".2.1.479": "5", prtAlerts + ".4.1.479": "8", prtAlerts + ".5.1.479": "2",
		prtAlerts + ".7.1.479": "808",
		prtAlerts + ".2.1.480": "5", prtAlerts + ".4.1.480": "10", prtAlerts + ".5.1.480": "1",
		prtAlerts + ".7.1.480": "1001",
		prtAlerts + ".2.1.500": "3", prtAlerts + ".4.1.500": "13", prtAlerts + ".5.1.500": "1",
		prtAlerts + ".7.1.500": "9999", prtAlerts + ".8.1.500": "0x" + hex.EncodeToString([]byte("Atasco dúplex")),
		prtAlerts + ".2.1.501": "1", prtAlerts + ".4.1.501": "13", prtAlerts + ".5.1.501": "1",
		prtAlerts + ".7.1.501": "8",
	}))
	if err != nil {
		t.Fatal(err)
	}

	want := "imp1: TASKalfa 308ci, serial XX00000000\n" +
		"  state:    idle; device warning\n" +
		"  display:  En reposo...\n" +
		"  counter:  32734 impressions\n" +
		"  supplies:\n" +
		"    TK-5195C (cyan)    83%\n" +
		"    magenta            unknown\n" +
		"    TK-5195Y (yellow)  5%\n" +
		"    TK-5195K (black)   53%\n" +
		"    Waste Toner Box    not full\n" +
		"  errors:   low toner\n" +
		"  alerts:   toner almost empty: TK-5195Y (yellow); paper empty: Cassette 1; Atasco dúplex, critical\n"
	if output != want {
		t.Fatalf("status\n%s\nwant\n%s", output, want)
	}
}

// A plotter whose printer is device 2, with three markers repeating one count and waste ink measured.
func TestStatusReadsThePrinterDeviceAndLevels(t *testing.T) {
	t.Parallel()

	output, err := runStatus(t, testCommunity, agentWith(map[string]string{
		hrPrinterEntry + ".1.2": "4", hrPrinterEntry + ".2.2": "0x0000",
		hrDeviceDescr + ".1": "'SCSI disk'", hrDeviceDescr + ".2": "'Designjet T795'", hrDeviceStatus + ".2": "2",
		prtMarker + ".3.2.1": "3", prtMarker + ".4.2.1": "0", prtMarker + ".3.2.2": "3", prtMarker + ".4.2.2": "0",
		prtSupplies + ".3.2.1": "1", prtSupplies + ".4.2.1": "3", prtSupplies + ".6.2.1": "'HP 72 (C9374A)'",
		prtSupplies + ".8.2.1": "-2", prtSupplies + ".9.2.1": "-3",
		prtSupplies + ".3.2.2": "0", prtSupplies + ".4.2.2": "4", prtSupplies + ".6.2.2": "'Waste ink'",
		prtSupplies + ".8.2.2": "1000", prtSupplies + ".9.2.2": "300",
		prtSupplies + ".3.2.3": "2", prtSupplies + ".4.2.3": "3", prtSupplies + ".6.2.3": "'Matte black'",
		prtSupplies + ".8.2.3": "-2", prtSupplies + ".9.2.3": "120",
		prtColorants + ".4.2.1": "'gray'", prtColorants + ".4.2.2": "'matteBlack'",
	}))
	if err != nil {
		t.Fatal(err)
	}

	want := "imp1: Designjet T795\n" +
		"  state:    printing; device running\n" +
		"  counter:  0 ten-thousandths of an inch\n" +
		"  supplies:\n" +
		"    HP 72 (C9374A) (gray)  some left\n" +
		"    Waste ink              30% free\n" +
		"    Matte black            level 120\n" +
		"  errors:   none\n" +
		"  alerts:   none\n"
	if output != want {
		t.Fatalf("status\n%s\nwant\n%s", output, want)
	}
}

func TestStatusNeedsCommunityAndPrinterMIB(t *testing.T) {
	t.Parallel()

	_, err := runStatus(t, "", agentWith(nil))
	if !errors.Is(err, action.ErrNoCommunity) {
		t.Fatalf("status without community error = %v", err)
	}

	_, err = runStatus(t, testCommunity, agentWith(map[string]string{hrDeviceDescr + ".1": "'Linux'"}))
	if !errors.Is(err, errNoPrinterMIB) {
		t.Fatalf("status of an agent without Printer-MIB error = %v", err)
	}
}

func TestDetectedNamesErrorBits(t *testing.T) {
	t.Parallel()

	// 0xA0 holds bits 0 and 2; 0x02 in the second byte is bit 14.
	got := detected([]byte{0xa0, 0x02})
	want := []string{"low paper", "low toner", "preventive maintenance overdue"}

	if !slices.Equal(got, want) {
		t.Fatalf("detected = %q, want %q", got, want)
	}

	if got := detected(nil); got != nil {
		t.Fatalf("detected(nil) = %q", got)
	}
}
