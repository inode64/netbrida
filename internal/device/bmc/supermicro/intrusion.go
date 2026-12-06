package supermicro

import (
	"cmp"
	"context"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/sleep"
)

// The chassis intrusion sensor of Redfish Chassis PhysicalSecurity stays asserted once the chassis was opened,
// until it is re-armed: by hand when IntrusionSensorReArm is Manual, as on Supermicro boards.
const (
	physicalField   = "PhysicalSecurity"
	intrusionField  = "IntrusionSensor"
	intrusionNormal = "Normal"
	stateReset      = "reset"
	// The BMC applies a re-arm some seconds after it accepts it (about 4 on an X11 with firmware 1.68), so
	// the sensor is read again every intrusionPoll for up to intrusionLimit.
	intrusionPoll  = 2 * time.Second
	intrusionLimit = 30 * time.Second
)

// physicalSecurity is PhysicalSecurity of Chassis: IntrusionSensor is Normal, HardwareIntrusion or
// TamperingDetected.
type physicalSecurity struct {
	IntrusionSensorNumber                 *int
	IntrusionSensor, IntrusionSensorReArm string
}

func intrusionSpec() *action.Spec {
	return &action.Spec{
		Run: intrusion, Kind: config.KindBMC, Name: "intrusion", Families: families(), Level: config.LevelRead,
		Change: uniform.ChangeUnlessShow(config.LevelAdmin),
		Summary: "Show the chassis intrusion sensor of the server by Redfish (Chassis PhysicalSecurity): Normal, " +
			"or HardwareIntrusion once the chassis was opened, which it stays until re-armed. reset re-arms it to " +
			"Normal once the opening is accounted for; events keeps the entries of each opening, and a chassis " +
			"still open asserts it again.",
		Params: []action.Param{{
			Name: uniform.ParamState, Type: action.String, Required: false,
			Description: "show (default) or reset.",
		}},
	}
}

func intrusion(ctx context.Context, req *action.Request) error {
	return intrusionWith(ctx, req, intrusionPoll, intrusionLimit)
}

func intrusionWith(ctx context.Context, req *action.Request, poll, limit time.Duration) error {
	state := req.Args.String(uniform.ParamState)
	if !slices.Contains([]string{"", uniform.StateShow, stateReset}, state) {
		return fmt.Errorf("%w: state must be show or reset, not %q", action.ErrArguments, state)
	}

	client, err := newRedfish(req)
	if err != nil {
		return err
	}

	sensor, etag, err := client.readIntrusion(ctx)
	if err != nil {
		return err
	}

	if sensor.IntrusionSensor == "" {
		return fmt.Errorf("%w: %s has no %s", errUnsupported, chassisPath, physicalField)
	}

	if state == stateReset && sensor.IntrusionSensor != intrusionNormal {
		sensor, err = client.rearm(ctx, req, etag, poll, limit)
		if err != nil {
			return err
		}
	}

	req.Printf("%s: %s", req.Name, describeIntrusion(&sensor))

	if sensor.IntrusionSensor != intrusionNormal {
		req.Printf("%s: the chassis was opened since the sensor was last re-armed: events lists when; once that "+
			"is accounted for, state reset re-arms it", req.Name)
	}

	return nil
}

// rearm sets the intrusion sensor back to Normal and waits for it to read so; a chassis still open asserts
// it again.
func (r *redfish) rearm(ctx context.Context, req *action.Request, etag string, poll, limit time.Duration,
) (physicalSecurity, error) {
	err := r.send(ctx, http.MethodPatch, chassisPath, map[string]any{
		physicalField: map[string]string{intrusionField: intrusionNormal},
	}, etag)
	if err != nil {
		return physicalSecurity{}, err
	}

	deadline := time.Now().Add(limit)

	for {
		sensor, _, err := r.readIntrusion(ctx)
		if err != nil {
			return physicalSecurity{}, err
		}

		if sensor.IntrusionSensor == intrusionNormal {
			req.Printf("%s: intrusion sensor re-armed", req.Name)

			return sensor, nil
		}

		if time.Now().After(deadline) {
			return physicalSecurity{}, fmt.Errorf("%w: the BMC took the reset but after %s the sensor reads %s; "+
				"the chassis may still be open", errUnexpected, limit, cmp.Or(sensor.IntrusionSensor, "nothing"))
		}

		err = sleep.For(ctx, poll)
		if err != nil {
			return physicalSecurity{}, err
		}
	}
}

// readIntrusion reads the intrusion sensor of the chassis and its ETag; IntrusionSensor is empty when the
// chassis has none.
func (r *redfish) readIntrusion(ctx context.Context) (physicalSecurity, string, error) {
	response, err := r.fetch(ctx, chassisPath)
	if err != nil {
		return physicalSecurity{}, "", err
	}

	var fields struct{ PhysicalSecurity physicalSecurity }

	err = decode(response.Body, &fields)
	if err != nil {
		return physicalSecurity{}, "", err
	}

	return fields.PhysicalSecurity, response.Header.Get("ETag"), nil
}

// describeIntrusion is the state of the sensor with its number and how it is re-armed.
func describeIntrusion(sensor *physicalSecurity) string {
	var details []string

	if sensor.IntrusionSensorNumber != nil {
		details = append(details, "sensor "+strconv.Itoa(*sensor.IntrusionSensorNumber))
	}

	if sensor.IntrusionSensorReArm != "" {
		details = append(details, "re-arm "+sensor.IntrusionSensorReArm)
	}

	line := "chassis intrusion " + sensor.IntrusionSensor
	if len(details) > 0 {
		line += " (" + strings.Join(details, ", ") + ")"
	}

	return line
}
