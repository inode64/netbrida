package network

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/transport/snmpclient"
	"github.com/inode64/netbrida/internal/transport/snmpclient/snmpfake"
)

func inventoryAgents() map[string]*snmpfake.Agent {
	text := snmpclient.TagString

	return map[string]*snmpfake.Agent{
		"192.0.2.30": {Variables: []snmpclient.Variable{
			variable(sysDescr, text, "JetStream 8-Port Gigabit Smart Switch"),
			variable(tplinkHardware, text, "SG2210MP 4.20"), variable(tplinkSoftware, text, "4.20.25 Build 20260509"),
			variable(tplinkSerial, text, "SN-TP-1"),
		}},
		"192.0.2.31": {Variables: []snmpclient.Variable{
			variable(sysDescr, text, "WS6-DGS-1210-28P/F1 6.33.004"),
		}},
		"192.0.2.32": {Variables: []snmpclient.Variable{
			variable(sysDescr, text, "APC Web/SNMP Management Card"),
			variable(apcIdentModel, text, "Smart-UPS 1500"), variable(apcIdentFirmware, text, "UPS 09.3"),
			variable(apcIdentSerial, text, "SN-APC-1"),
		}},
		"192.0.2.33": {Variables: []snmpclient.Variable{
			variable(sysDescr, text, "FS switch"),
			variable(entClass+".1", snmpclient.TagInteger, "11"), variable(entClass+".2", snmpclient.TagInteger, "3"),
			variable(entPhysical+".13.2", text, "S3900-24T4S"), variable(entPhysical+".11.2", text, "SN-FS-1"),
			variable(entPhysical+".10.2", text, "2.2.0D"),
		}},
		"192.0.2.35": {Variables: []snmpclient.Variable{
			variable(sysDescr, text, "KYOCERA Document Solutions Printing System"),
			variable(printerModel, text, "TASKalfa 308ci"), variable(printerSerial, text, "SN-PRN-1"),
		}},
		"192.0.2.36": {Variables: []snmpclient.Variable{
			variable(sysDescr, text, "Linux ds 4.4.302+ #72806 SMP x86_64"),
			variable(synologyModel, text, "DS920+"), variable(synologySerial, text, "SN-NAS-1"),
			variable(synologyVersion, text, "DSM 7.2.1-69057 Update 5"),
		}},
		// A device 1 of HOST-RESOURCES-MIB that is not a printer is not taken as the model.
		"192.0.2.37": {Variables: []snmpclient.Variable{
			variable(sysDescr, text, "Linux gw 5.10"), variable(printerModel, text, "GenuineIntel CPU"),
		}},
	}
}

func runInventory(t *testing.T, args map[string]any) (string, error) {
	t.Helper()

	dir := t.TempDir()

	err := os.WriteFile(filepath.Join(dir, "sw-tp-20261204-031500.cfg"), []byte("config"), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	cfg, err := config.Parse([]byte("global:\n  user: admin\n  password: Secret123\n  backups: " + dir +
		"\n  snmp:\n    community: " + testCommunity + "\ndevices:\n" +
		"  sw-tp:\n    address: 192.0.2.30\n    type: switch\n" +
		"  sw-dl:\n    address: 192.0.2.31\n    type: switch\n    family: dlink-dgs1210\n" +
		"  ups-a:\n    address: 192.0.2.32\n    type: ups\n" +
		"  sw-fs:\n    address: 192.0.2.33\n    type: switch\n" +
		"  sw-off:\n    address: 192.0.2.34\n    type: switch\n" +
		"  imp:\n    address: 192.0.2.35\n    type: printer\n" +
		"  nas-s:\n    address: 192.0.2.36\n    type: nas\n    family: synology\n" +
		"  sw-gw:\n    address: 192.0.2.37\n    type: switch\n" +
		"  cam:\n    address: 192.0.2.38\n    type: camera\n    family: dahua\n" +
		"  cam-off:\n    address: 192.0.2.39\n    type: camera\n    family: dahua\n" +
		"  cam-sn:\n    address: 192.0.2.40\n    type: camera\n    family: dahua\n"))
	if err != nil {
		t.Fatal(err)
	}

	agents := inventoryAgents()
	functions := &functions{
		knock: nil, dhcp: nil, dns: nil, poison: nil, ipv6: nil,
		hostKey: nil, certificate: nil, redirects: nil, sip: nil,
		connect: func(host string, _ *snmpclient.Options) snmpclient.Agent {
			return orSilent(agents[host])
		},
		probe: func(context.Context, string, string) bool { return false }, arp: "", vendorFiles: nil,
		own: nil, now: nil, wait: nil, sys: "", listen: nil,
		leaseFiles: nil,
	}

	return invoke(t, nil, append(functions.specs(), inventoryUptimes()...), &action.Invocation{
		Config: cfg, Out: nil, Progress: nil, Access: nil, Args: testArgs(args), Device: "", Function: "inventory",
		Limit: config.LevelRead,
	})
}

// inventoryUptimes stand for the uptime functions inventory logs in with. The cameras have no SNMP: the uptime
// of their family logs in to the two that answer, and one of them shows only its serial. The agent of the
// DGS-1210 publishes no serial, which its uptime shows, with a model the SNMP one wins over.
func inventoryUptimes() []*action.Spec {
	cameraUptime := uniform.UptimeSpec(config.KindCamera, []string{"dahua"}, "",
		func(_ context.Context, req *action.Request) error {
			if req.Name == "cam-sn" {
				only := uniform.System{Name: "", Model: "", Serial: "SN-CAM-2", Firmware: "", Uptime: ""}
				uniform.PrintSystem(req, only)

				return nil
			}

			if req.Name != "cam" {
				return errFixture
			}

			uniform.PrintSystem(req, uniform.System{
				Name: "cam", Model: "IPC-HDBW2431E", Serial: "SN-CAM-1", Firmware: "2.820.0", Uptime: "",
			})

			return nil
		})
	switchUptime := uniform.UptimeSpec(config.KindSwitch, []string{"dlink-dgs1210"}, "",
		func(_ context.Context, req *action.Request) error {
			uniform.PrintSystem(req, uniform.System{
				Name: "", Model: "DGS-1210-28P", Serial: "SN-DL-1", Firmware: "6.33.004", Uptime: "",
			})

			return nil
		})

	return []*action.Spec{cameraUptime, switchUptime}
}

// orSilent stands for an agent that does not answer when the test has none for the host.
func orSilent(found *snmpfake.Agent) *snmpfake.Agent {
	if found == nil {
		return snmpfake.Silent()
	}

	return found
}

func TestInventoryReadsTheBestSourceOfEachDevice(t *testing.T) {
	t.Parallel()

	output, err := runInventory(t, nil)
	if err != nil {
		t.Fatal(err)
	}

	want := "DEVICE   TYPE     MODEL                       SERIAL    FIRMWARE                  BACKUP\n" +
		"cam      camera   IPC-HDBW2431E               SN-CAM-1  2.820.0                   none\n" +
		"cam-off  camera   no answer: request timeout  -         -                         none\n" +
		"cam-sn   camera   -                           SN-CAM-2  -                         none\n" +
		"imp      printer  TASKalfa 308ci              SN-PRN-1  -                         none\n" +
		"nas-s    nas      DS920+                      SN-NAS-1  DSM 7.2.1-69057 Update 5  none\n" +
		"sw-dl    switch   WS6-DGS-1210-28P/F1         SN-DL-1   6.33.004                  none\n" +
		"sw-fs    switch   S3900-24T4S                 SN-FS-1   2.2.0D                    none\n" +
		"sw-gw    switch   Linux gw                    -         5.10                      none\n" +
		"sw-off   switch   no answer: request timeout  -         -                         none\n" +
		"sw-tp    switch   SG2210MP                    SN-TP-1   4.20.25 Build 20260509    2026-12-04 03:15\n" +
		"ups-a    ups      Smart-UPS 1500              SN-APC-1  UPS 09.3                  none\n"
	if output != want {
		t.Fatalf("inventory\n%s\nwant\n%s", output, want)
	}

	output, err = runInventory(t, map[string]any{paramJSON: true, paramType: "ups"})
	if err != nil {
		t.Fatal(err)
	}

	var report struct {
		Devices []identity `json:"devices"`
	}

	err = json.Unmarshal([]byte(output), &report)
	if err != nil || len(report.Devices) != 1 || report.Devices[0].Serial != "SN-APC-1" {
		t.Fatalf("inventory JSON = %v\n%s", err, output)
	}
}

// The client gives a text of several lines in hexadecimal, and only the first line names the model.
func TestInventoryTakesTheFirstLineOfTheDescription(t *testing.T) {
	t.Parallel()

	for description, want := range map[string][2]string{
		"ExampleSwitch 24G\r\nSoftware Version 5.2.1": {"ExampleSwitch 24G", ""},
		"Linux bmc 4.14\nmore":                        {"Linux bmc", "4.14"},
	} {
		found := identify(t.Context(), snmpfake.With(map[string]string{
			sysDescr: "0x" + hex.EncodeToString([]byte(description)),
		}))
		if found.Model != want[0] || found.Firmware != want[1] {
			t.Errorf("%q = model %q, firmware %q; want %q", description, found.Model, found.Firmware, want)
		}
	}
}

func TestInventoryReadsAChassisWithAnAccent(t *testing.T) {
	t.Parallel()

	const model = "Conmutador básico"

	agent := &snmpfake.Agent{Variables: []snmpclient.Variable{
		variable(entClass+".1", snmpclient.TagInteger, entChassis),
		variable(entPhysical+"."+entModel+".1", snmpclient.TagHexString, hex.EncodeToString([]byte(model))),
	}}

	if got := entityChassis(t.Context(), agent)[entModel]; got != model {
		t.Errorf("model = %q; want %q", got, model)
	}
}
