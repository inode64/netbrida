package supermicro

import (
	"errors"
	"net/http"
	"strings"
	"testing"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
)

func TestSensorsListThePresentReadingsAndTheAlarms(t *testing.T) {
	t.Parallel()

	_, address, caFile := newFake(t)
	req, out := request(t, address, caFile, nil)

	output := finish(t, req, out, sensors(t.Context(), req))

	want := "SENSOR              READING           THRESHOLDS                   HEALTH\n" +
		"CPU Temp            48 °C             warn 95 °C, critical 100 °C  OK\n" +
		"FAN1                2000 RPM          critical below 500 RPM       OK\n" +
		"Power Supply Bay 1  out 145 W, 230 V  -                            OK\n" +
		"Power Supply Bay 2  -                 -                            Critical\n" +
		"12V                 12.32 V           -                            OK\n" +
		"power System Power Control: 285 W (average 296 W, peak 327 W) of 800 W\n" +
		"redundancy PowerSupply Redundancy Group 1: Failover, Warning, 1 needed\n" +
		"bmc1: 2 not OK: Power Supply Bay 2 Critical; redundancy PowerSupply Redundancy Group 1: Warning\n"
	if output != want {
		t.Fatalf("sensors output\n%s\nwant\n%s", output, want)
	}
}

// A failed fan or sensor may have no reading at all, which must not pass for every sensor being OK.
func TestSensorsListWhatFailsWithoutAReading(t *testing.T) {
	t.Parallel()

	_, address, caFile := newFakeBehind(t, func(writer http.ResponseWriter, request *http.Request) bool {
		switch request.URL.Path {
		case thermalPath:
			write(writer, `{"Temperatures": [{"Name": "CPU Temp", "ReadingCelsius": null, `+
				`"Status": {"State": "Enabled", "Health": "Warning"}}, `+
				`{"Name": "GPU Temp", "ReadingCelsius": null, "Status": {"State": "Enabled", "Health": "OK"}}], `+
				`"Fans": [{"Name": "FAN1", "Reading": null, "ReadingUnits": "RPM", `+
				`"Status": {"State": "Enabled", "Health": "Critical"}}]}`)
		case powerPath:
			write(writer, `{"Voltages": [{"Name": "12V", "Status": {"State": "Enabled", "Health": "Critical"}}]}`)
		default:
			return false
		}

		return true
	})
	req, out := request(t, address, caFile, nil)

	output := finish(t, req, out, sensors(t.Context(), req))

	want := "SENSOR    READING  THRESHOLDS  HEALTH\n" +
		"CPU Temp  -        -           Warning\n" +
		"FAN1      -        -           Critical\n" +
		"12V       -        -           Critical\n" +
		"bmc1: 3 not OK: CPU Temp Warning; FAN1 Critical; 12V Critical\n"
	if output != want {
		t.Fatalf("sensors output\n%s\nwant\n%s", output, want)
	}
}

func TestBootShowsAndSetsTheOverrideByTheNamesOfTheBMC(t *testing.T) {
	t.Parallel()

	fake, address, caFile := newFake(t)
	fake.bootTarget, fake.bootEnabled = "None", "Disabled"

	req, out := request(t, address, caFile, nil)

	output := finish(t, req, out, boot(t.Context(), req))
	if output != "bmc1: boot override None, Disabled, mode UEFI (targets: None, Pxe, Hdd, CD/DVD, BiosSetup, "+
		"UsbKey, UefiHdd)\n" {
		t.Fatalf("boot show = %q", output)
	}

	for _, test := range []struct {
		args          map[string]any
		patch, result string
	}{
		{args: map[string]any{paramTarget: "cd"}, patch: `{"Boot":{"BootSourceOverrideEnabled":"Once",` +
			`"BootSourceOverrideTarget":"CD/DVD"}}`, result: "CD/DVD, Once"},
		{args: map[string]any{paramTarget: "uefihdd", "persistent": true}, patch: `{"Boot":{` +
			`"BootSourceOverrideEnabled":"Continuous","BootSourceOverrideTarget":"UefiHdd"}}`, result: "UefiHdd, Continuous"},
		{args: map[string]any{paramTarget: "none"}, patch: `{"Boot":{"BootSourceOverrideEnabled":"Disabled",` +
			`"BootSourceOverrideTarget":"None"}}`, result: "None, Disabled"},
	} {
		req, out = request(t, address, caFile, test.args)

		output = finish(t, req, out, boot(t.Context(), req))
		if !strings.HasPrefix(output, "bmc1: boot override "+test.result+",") ||
			fake.changes[len(fake.changes)-1] != `PATCH `+systemPath+` "sys1" `+test.patch {
			t.Fatalf("boot %v = %q, changes %v", test.args, output, fake.changes)
		}
	}

	req, _ = request(t, address, caFile, map[string]any{paramTarget: "floppy"})

	err := boot(t.Context(), req)
	if !errors.Is(err, action.ErrArguments) {
		t.Fatalf("boot to a target the BMC does not list error = %v", err)
	}
}

// Redfish takes the override back to Disabled after the boot it was for, and says nothing of its target: an
// override that is off is none, whatever target it keeps.
func TestBootNoneTakesAnOverrideThatIsOffAlready(t *testing.T) {
	t.Parallel()

	fake, address, caFile := newFake(t)
	fake.bootTarget, fake.bootEnabled, fake.keepsTarget = "Pxe", bootDisabled, true

	req, out := request(t, address, caFile, map[string]any{paramTarget: "none"})

	output := finish(t, req, out, boot(t.Context(), req))
	if !strings.HasPrefix(output, "bmc1: boot override Pxe, Disabled,") {
		t.Fatalf("boot none = %q", output)
	}
}

func TestBootNeedsAdminAccessToChange(t *testing.T) {
	t.Parallel()

	for _, spec := range sensorSpecs() {
		if spec.Name != "boot" {
			continue
		}

		show := action.NewArgs()
		change := action.NewArgs()
		change.Set(paramTarget, "pxe")

		if spec.Needs(show) != config.LevelRead || spec.Needs(change) != config.LevelAdmin {
			t.Fatalf("boot needs %s to show and %s to change", spec.Needs(show), spec.Needs(change))
		}

		return
	}

	t.Fatal("no boot function")
}

// A BMC may list its sensors without a reading while the server is off, or answer no list at all.
func TestSensorsWithoutAnyReadingAreNotOK(t *testing.T) {
	t.Parallel()

	for name, pages := range map[string][2]string{
		"no list": {`{}`, `{}`},
		"no reading": {
			`{"Temperatures": [{"Name": "CPU Temp", "ReadingCelsius": null, "Status": {"State": "Enabled"}}]}`,
			`{"Voltages": [{"Name": "12V", "ReadingVolts": null, "Status": {"State": "Enabled"}}]}`,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			_, address, caFile := newFakeBehind(t, func(writer http.ResponseWriter, request *http.Request) bool {
				switch request.URL.Path {
				case thermalPath:
					write(writer, pages[0])
				case powerPath:
					write(writer, pages[1])
				default:
					return false
				}

				return true
			})
			req, out := request(t, address, caFile, nil)

			output := finish(t, req, out, sensors(t.Context(), req))
			if strings.Contains(output, "reads OK") || !strings.Contains(output, "no reading of any sensor") {
				t.Fatalf("sensors shows %q", output)
			}
		})
	}
}

// A server that is off: the supply, on standby power, reads OK and nothing else gives a reading.
func TestSensorsTellsHowManyGiveNoReading(t *testing.T) {
	t.Parallel()

	const silent = `"Status": {"State": "Enabled"}}]`

	_, address, caFile := newFakeBehind(t, func(writer http.ResponseWriter, request *http.Request) bool {
		switch request.URL.Path {
		case thermalPath:
			write(writer, `{"Temperatures": [{"Name": "CPU Temp", "ReadingCelsius": null, `+silent+
				`, "Fans": [{"Name": "FAN9", "Status": {"State": "Absent"}}, {"Name": "FAN1", "Reading": null, `+silent+`}`)
		case powerPath:
			write(writer, `{"PowerSupplies": [{"Name": "PS1", "LineInputVoltage": 230, "Status": {"State": "Enabled", `+
				`"Health": "OK"}}], "Voltages": [{"Name": "12V", "ReadingVolts": null, `+silent+`}`)
		default:
			return false
		}

		return true
	})
	req, out := request(t, address, caFile, nil)

	output := finish(t, req, out, sensors(t.Context(), req))
	if !strings.Contains(output, "every sensor with a reading reads OK; 3 give none") {
		t.Fatalf("sensors shows\n%s", output)
	}
}
