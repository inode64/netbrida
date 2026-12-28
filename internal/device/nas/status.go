package nas

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/transport/snmpclient"
)

const (
	statusTimeout = 5 * time.Second
	missing       = "-"
	kibibyte      = 1024
)

// ErrNoMIB reports an agent without the MIB of the family configured for the NAS.
var ErrNoMIB = errors.New("the SNMP agent does not publish the MIB of this family")

// Reader reads the state of a NAS of one family from its agent.
type Reader func(ctx context.Context, client snmpclient.Agent) (*State, error)

// WebReader reads the state of a NAS of one family through its web API, with the password of the device.
type WebReader func(ctx context.Context, req *action.Request) (*State, error)

// Item is a volume or a disk: its name and its state, already written for the reader.
type Item struct {
	Name, State string
}

// State is what status shows of a NAS.
type State struct {
	Model, Serial, Firmware string
	// System is the general state: status, temperature, power supplies and fans, as the family reports them.
	System         []string
	Volumes, Disks []Item
	Alarms         []string
}

// StatusSpec is the status function of a family, whose read fills in the state. A family with web reads
// through it a NAS whose entry has a password of its own, and by SNMP the others.
func StatusSpec(family string, connect snmpclient.Connect, read Reader, web WebReader) *action.Spec {
	return &action.Spec{
		Run: func(ctx context.Context, req *action.Request) error {
			if web != nil && req.Device.OwnPassword() {
				state, err := web(ctx, req)
				if err != nil {
					return err
				}

				printState(req, state)

				return nil
			}

			return status(ctx, req, connect, read)
		},
		Kind: config.KindNAS, Name: "status", Families: []string{family}, Change: nil,
		Level: config.LevelRead, Params: nil,
		Summary: "Show the state of the NAS by SNMP, read only: model, serial and firmware where the NAS " +
			"reports them, the general state (status, temperature, power supplies and fans), each volume with " +
			"its state and free space, and each disk with its model, state and temperature, with the alarms " +
			"at the end. Synology: SYNOLOGY-SYSTEM, DISK and RAID MIBs; QNAP: the system tables of NAS-MIB, " +
			"whose volume and SMART states are shown as the NAS words them. A QNAP whose entry has a password " +
			"of its own is read instead through the QTS web API over HTTPS (authLogin.cgi, manaRequest.cgi, " +
			"chartReq.cgi, qsmart.cgi and sysRequest.cgi), which adds the serial number, the firmware update QTS " +
			"offers, the overall health, the CPU and system temperatures and the system fans.",
	}
}

func status(ctx context.Context, req *action.Request, connect snmpclient.Connect, read Reader) error {
	community, err := req.SNMPCommunity()
	if err != nil {
		return err
	}

	client := connect(req.Address(), &snmpclient.Options{
		Community: community, Timeout: statusTimeout, Retries: 1, Port: 0,
	})

	state, err := read(ctx, client)
	if err != nil {
		return err
	}

	printState(req, state)

	return nil
}

// Table walks the entry of a table of the NAS.
func Table(ctx context.Context, client snmpclient.Walker, entry string) (snmpclient.Table, error) {
	rows, err := snmpclient.ReadTable(ctx, client, entry)
	if err != nil {
		return nil, fmt.Errorf("by SNMP: %w", err)
	}

	return rows, nil
}

// Size writes a number of bytes in binary units, such as "1.8 TiB".
func Size(bytes uint64) string {
	value, unit := float64(bytes), 0
	units := []string{"B", "KiB", "MiB", "GiB", "TiB", "PiB"}

	for value >= kibibyte && unit < len(units)-1 {
		value /= kibibyte
		unit++
	}

	if unit == 0 {
		return fmt.Sprintf("%d B", bytes)
	}

	return fmt.Sprintf("%.1f %s", value, units[unit])
}

func printState(req *action.Request, state *State) {
	heading := cmp.Or(state.Model, "NAS")
	if state.Serial != "" {
		heading += ", serial " + state.Serial
	}

	if state.Firmware != "" {
		heading += ", " + state.Firmware
	}

	req.Printf("%s: %s", req.Name, heading)
	req.Printf("  system:   %s", cmp.Or(strings.Join(state.System, ", "), missing))
	printItems(req, "volumes:", state.Volumes)
	printItems(req, "disks:  ", state.Disks)

	none := "none"
	if len(state.System)+len(state.Volumes)+len(state.Disks) == 0 {
		// An agent that gives none of them has not said that nothing is wrong.
		none = missing
	}

	req.Printf("  alarms:   %s", cmp.Or(strings.Join(state.Alarms, "; "), none))
}

func printItems(req *action.Request, label string, items []Item) {
	if len(items) == 0 {
		req.Printf("  %s  %s", label, missing)

		return
	}

	req.Printf("  %s", strings.TrimSpace(label))

	width := 0
	for _, item := range items {
		width = max(width, len([]rune(item.Name)))
	}

	for _, item := range items {
		req.Printf("    %s%s  %s", item.Name, strings.Repeat(" ", width-len([]rune(item.Name))), item.State)
	}
}
