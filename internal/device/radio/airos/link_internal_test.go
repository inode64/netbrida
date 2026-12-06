package airos

import (
	"errors"
	"strings"
	"testing"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/device/uniform"
)

// linkStatus has the shape of mca-status, a device line of pairs and then one pair per line, with made-up
// values and a key per chain.
const linkStatus = "deviceName=radio-test,deviceId=00:00:5E:00:53:01,firmwareVersion=XC.v8.7.25," +
	"platform=LiteBeam 5AC,deviceIp=192.0.2.20\nwlanOpmode=sta-ptp\nessid=link, north\nfreq=5200\nchanbw=80\n" +
	"signal=-58\nrssi=38\nnoise=-92\nwlanTxRate=650\nwlanRxRate=585\nwlanConnections=1\n" +
	"wlanPollingCapacity=480000\nchain0Signal=-60\nchain1Signal=-61\n"

func TestLinkReadsMCAStatus(t *testing.T) {
	t.Parallel()

	fake := newFakeRadio(t)
	radio, req, out := testHost(t, fake, map[string]any{"raw": true})

	err := radio.link(t.Context())
	if err != nil {
		t.Fatal(err)
	}

	text := output(t, req, out)
	for _, want := range []string{
		"mode             sta-ptp\n", "ESSID            link, north\n", "frequency        5200 MHz\n",
		"channel width    80 MHz\n", "signal           -58 dBm\n", "noise            -92 dBm\n",
		"signal to noise  34 dB\n", "CCQ              -\n", "TX rate          650 Mbit/s\n",
		"airMAX           wlanPollingCapacity=480000\n", "chains           0: -60 dBm, 1: -61 dBm\n",
		"\nmca-status:\ndeviceName=radio-test,",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("link output lacks %q:\n%s", want, text)
		}
	}

	if values := statusValues(linkStatus); values["platform"] != "LiteBeam 5AC" || values["essid"] != "link, north" {
		t.Fatalf("statusValues = %v", values)
	}
}

// mca-status gives the CCQ in tenths of a percent: the web of an XW 6.3 radio shows ccq=748 as 74.8 %.
func TestLinkShowsTheCCQInPercent(t *testing.T) {
	t.Parallel()

	for value, want := range map[string]string{"748": "74.8", "640": "64", "1000": "100", "-": "-", "": ""} {
		if got := fromTenths(value); got != want {
			t.Errorf("fromTenths(%q) = %q; want %q", value, got, want)
		}
	}
}

// airOS 6 gives the airMAX state and its quality and capacity in percent; a Bullet M2 6.3.14 without airMAX
// gives wlanPolling=0. Other firmware keeps its pairs as they come.
func TestLinkDescribesAirMAX(t *testing.T) {
	t.Parallel()

	// The device line of mca-status, as statusValues reads it, and the polling lines.
	const airOS6 = "deviceName=b,firmwareVersion=XM.ar7240.v6.3.14.33424.240826.1844,platform=Bullet M2\n"

	const airOS8 = "deviceName=l,firmwareVersion=XC.v8.7.25\n"

	for status, want := range map[string]string{
		airOS6 + "wlanPolling=0\nwlanPollingQuality=0\nwlanPollingCapacity=0\n":   "off",
		airOS6 + "wlanPolling=1\nwlanPollingQuality=93\nwlanPollingCapacity=72\n": "on, quality 93 %, capacity 72 %",
		airOS6 + "wlanPolling=1\n":                             "on, quality -, capacity -",
		airOS8 + "wlanPolling=1\nwlanPollingCapacity=480000\n": "wlanPollingCapacity=480000",
	} {
		if got := airMAX(statusValues(status)); got != want {
			t.Errorf("airMAX of %q = %q; want %q", status, got, want)
		}
	}
}

func TestCheckLogsInBySSH(t *testing.T) {
	t.Parallel()

	fake := newFakeRadio(t)
	radio, req, out := testHost(t, fake, nil)

	err := radio.check(t.Context())
	if err != nil || output(t, req, out) != "radio1 (airos): console login as admin accepted (SSH)\n" {
		t.Fatalf("check = %q, %v", out.String(), err)
	}

	web, _, _ := testHost(t, fake, map[string]any{uniform.ParamVia: uniform.ViaWeb})

	err = web.check(t.Context())
	if !errors.Is(err, action.ErrUnsupported) {
		t.Fatalf("check of the web error = %v", err)
	}
}
