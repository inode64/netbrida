package nas_test

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/nas"
	"github.com/inode64/netbrida/internal/device/nas/qnap"
	"github.com/inode64/netbrida/internal/device/nas/synology"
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

// agentWith holds values by OID: numbers are integers and 'quoted' values strings.
func agentWith(values map[string]string) *fakeAgent {
	agent := &fakeAgent{variables: nil}

	for oid, value := range values {
		variable := snmpclient.Variable{OID: strings.TrimPrefix(oid, "."), Type: snmpclient.TagInteger, Value: value}
		if strings.HasPrefix(value, "'") {
			variable.Type, variable.Value = snmpclient.TagString, strings.Trim(value, "'")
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

func runStatus(t *testing.T, family, community string, read nas.Reader, fake *fakeAgent) (string, error) {
	t.Helper()

	snmp := ""
	if community != "" {
		snmp = "  snmp:\n    community: " + community + "\n"
	}

	cfg, err := config.Parse([]byte("global:\n" + snmp + "devices:\n  nas1:\n    address: 192.0.2.40\n" +
		"    type: nas\n    family: " + family + "\n"))
	if err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer

	req := action.NewRequest(cfg, "nas1", cfg.Devices["nas1"], action.NewArgs(), secret.NewMasker(&out))
	connect := func(host string, options *snmpclient.Options) snmpclient.Agent {
		if host != "192.0.2.40" || options.Community != testCommunity {
			t.Errorf("connect(%s, %q)", host, options.Community)
		}

		return fake
	}

	err = nas.StatusSpec(family, connect, read).Run(t.Context(), req)

	return out.String(), err
}

// A Synology with a failed CPU fan, a degraded volume and a crashed disk.
func TestSynologyStatus(t *testing.T) {
	t.Parallel()

	output, err := runStatus(t, nas.Synology, testCommunity, synology.Read, agentWith(map[string]string{
		".1.3.6.1.4.1.6574.1.1.0": "1", ".1.3.6.1.4.1.6574.1.2.0": "41", ".1.3.6.1.4.1.6574.1.3.0": "1",
		".1.3.6.1.4.1.6574.1.4.1.0": "1", ".1.3.6.1.4.1.6574.1.4.2.0": "2",
		".1.3.6.1.4.1.6574.1.5.1.0": "'DS920+'", ".1.3.6.1.4.1.6574.1.5.2.0": "'XXXXXXXXXXXX'",
		".1.3.6.1.4.1.6574.1.5.3.0": "'DSM 7.2.1-69057 Update 5'", ".1.3.6.1.4.1.6574.1.5.4.0": "1",
		// raidTable: a storage pool, and a volume with 2 TiB free of 7 TiB.
		".1.3.6.1.4.1.6574.3.1.1.2.0": "'Storage Pool 1'", ".1.3.6.1.4.1.6574.3.1.1.3.0": "1",
		".1.3.6.1.4.1.6574.3.1.1.2.1": "'Volume 1'", ".1.3.6.1.4.1.6574.3.1.1.3.1": "11",
		".1.3.6.1.4.1.6574.3.1.1.4.1": "2199023255552", ".1.3.6.1.4.1.6574.3.1.1.5.1": "7696581394432",
		// diskTable: a sound disk and a crashed one in critical health.
		".1.3.6.1.4.1.6574.2.1.1.2.0": "'Disk 1'", ".1.3.6.1.4.1.6574.2.1.1.3.0": "'WD40EFRX-68N32N0  '",
		".1.3.6.1.4.1.6574.2.1.1.5.0": "1", ".1.3.6.1.4.1.6574.2.1.1.6.0": "35",
		".1.3.6.1.4.1.6574.2.1.1.13.0": "1",
		".1.3.6.1.4.1.6574.2.1.1.2.1":  "'Disk 2'", ".1.3.6.1.4.1.6574.2.1.1.3.1": "'ST4000VN008'",
		".1.3.6.1.4.1.6574.2.1.1.5.1": "5", ".1.3.6.1.4.1.6574.2.1.1.6.1": "38",
		".1.3.6.1.4.1.6574.2.1.1.13.1": "3",
	}))
	if err != nil {
		t.Fatal(err)
	}

	want := "nas1: DS920+, serial XXXXXXXXXXXX, DSM 7.2.1-69057 Update 5 (update available)\n" +
		"  system:   normal, 41 °C, power normal, system fan normal, CPU fan failed\n" +
		"  volumes:\n" +
		"    Storage Pool 1  normal\n" +
		"    Volume 1        degraded, 2.0 TiB free of 7.0 TiB\n" +
		"  disks:\n" +
		"    Disk 1  WD40EFRX-68N32N0, normal, 35 °C\n" +
		"    Disk 2  ST4000VN008, crashed, health critical, 38 °C\n" +
		"  alarms:   CPU fan failed; Volume 1 degraded; Disk 2 health critical; Disk 2 crashed\n"
	if output != want {
		t.Fatalf("status\n%s\nwant\n%s", output, want)
	}
}

// A QNAP with a degraded volume, a disk with read errors and an empty bay, which is left out.
func TestQNAPStatus(t *testing.T) {
	t.Parallel()

	output, err := runStatus(t, nas.QNAP, testCommunity, qnap.Read, agentWith(map[string]string{
		".1.3.6.1.4.1.24681.1.2.12.0": "'TS-453D'", ".1.3.6.1.4.1.24681.1.2.6.0": "'41 C/105 F'",
		".1.3.6.1.4.1.24681.1.2.11.1.2.1": "'HDD1'", ".1.3.6.1.4.1.24681.1.2.11.1.3.1": "'36 C/96 F'",
		".1.3.6.1.4.1.24681.1.2.11.1.4.1": "0", ".1.3.6.1.4.1.24681.1.2.11.1.5.1": "'WDC WD40EFRX-68N32N0'",
		".1.3.6.1.4.1.24681.1.2.11.1.6.1": "'3.64 TB'", ".1.3.6.1.4.1.24681.1.2.11.1.7.1": "'GOOD'",
		".1.3.6.1.4.1.24681.1.2.11.1.2.2": "'HDD2'", ".1.3.6.1.4.1.24681.1.2.11.1.3.2": "'40 C/104 F'",
		".1.3.6.1.4.1.24681.1.2.11.1.4.2": "-9", ".1.3.6.1.4.1.24681.1.2.11.1.5.2": "'ST4000VN008'",
		".1.3.6.1.4.1.24681.1.2.11.1.6.2": "'3.64 TB'", ".1.3.6.1.4.1.24681.1.2.11.1.7.2": "'Abnormal'",
		".1.3.6.1.4.1.24681.1.2.11.1.2.3": "'HDD3'", ".1.3.6.1.4.1.24681.1.2.11.1.4.3": "-5",
		".1.3.6.1.4.1.24681.1.2.17.1.2.1": "'[RAID 1] DataVol1'", ".1.3.6.1.4.1.24681.1.2.17.1.3.1": "'EXT4'",
		".1.3.6.1.4.1.24681.1.2.17.1.4.1": "'3.58 TB'", ".1.3.6.1.4.1.24681.1.2.17.1.5.1": "'1.20 TB'",
		".1.3.6.1.4.1.24681.1.2.17.1.6.1": "'Degraded'",
	}))
	if err != nil {
		t.Fatal(err)
	}

	want := "nas1: TS-453D\n" +
		"  system:   41 C/105 F\n" +
		"  volumes:\n" +
		"    [RAID 1] DataVol1  Degraded, EXT4, 1.20 TB free of 3.58 TB\n" +
		"  disks:\n" +
		"    HDD1  WDC WD40EFRX-68N32N0 3.64 TB, ready, SMART GOOD, 36 C/96 F\n" +
		"    HDD2  ST4000VN008 3.64 TB, read or write error, SMART Abnormal, 40 C/104 F\n" +
		"  alarms:   [RAID 1] DataVol1 Degraded; HDD2 read or write error\n"
	if output != want {
		t.Fatalf("status\n%s\nwant\n%s", output, want)
	}
}

func TestStatusNeedsCommunityAndTheMIBOfTheFamily(t *testing.T) {
	t.Parallel()

	_, err := runStatus(t, nas.Synology, "", synology.Read, agentWith(nil))
	if err == nil || !strings.Contains(err.Error(), "no SNMP community") {
		t.Fatalf("status without community error = %v", err)
	}

	for family, read := range map[string]nas.Reader{nas.Synology: synology.Read, nas.QNAP: qnap.Read} {
		_, err = runStatus(t, family, testCommunity, read, agentWith(map[string]string{
			".1.3.6.1.2.1.1.1.0": "'Linux'",
		}))
		if !errors.Is(err, nas.ErrNoMIB) {
			t.Fatalf("%s status of an agent without its MIB error = %v", family, err)
		}
	}
}

func TestNASNeedsItsFamily(t *testing.T) {
	t.Parallel()

	cfg, err := config.Parse([]byte("devices:\n  nas1:\n    address: 192.0.2.40\n    type: nas\n"))
	if err != nil {
		t.Fatal(err)
	}

	_, err = nas.Kind().Resolve(t.Context(), cfg, "nas1", cfg.Devices["nas1"])
	if !errors.Is(err, nas.ErrFamily) {
		t.Fatalf("resolve error = %v", err)
	}
}

func TestSize(t *testing.T) {
	t.Parallel()

	for size, want := range map[uint64]string{512: "512 B", 1536: "1.5 KiB", 7696581394432: "7.0 TiB"} {
		if got := nas.Size(size); got != want {
			t.Errorf("Size(%d) = %q, want %q", size, got, want)
		}
	}
}
