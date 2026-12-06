package supermicro

import (
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/uniform"
)

// asserted is the reading of a sensor whose chassis was opened.
const asserted = "HardwareIntrusion"

const reArmPatch = `PATCH ` + chassisPath + ` "ch1" {"PhysicalSecurity":{"IntrusionSensor":"Normal"}}`

func TestIntrusionShowsTheSensor(t *testing.T) {
	t.Parallel()

	fake, address, caFile := newFake(t)
	fake.intrusion = asserted
	req, out := request(t, address, caFile, nil)

	output := finish(t, req, out, intrusion(t.Context(), req))

	want := "bmc1: chassis intrusion HardwareIntrusion (sensor 170, re-arm Manual)\n" +
		"bmc1: the chassis was opened since the sensor was last re-armed: events lists when; once that is " +
		"accounted for, state reset re-arms it\n"
	if output != want || len(fake.changes) != 0 {
		t.Fatalf("intrusion = %q, changes %v; want\n%s", output, fake.changes, want)
	}
}

// rearmWithin runs intrusion polling every millisecond for up to limit.
func rearmWithin(t *testing.T, req *action.Request, limit time.Duration) error {
	t.Helper()

	return intrusionWith(t.Context(), req, time.Millisecond, limit)
}

func TestIntrusionResetReArmsTheSensor(t *testing.T) {
	t.Parallel()

	fake, address, caFile := newFake(t)
	// The BMC still shows the opening on the first two reads after it takes the re-arm.
	fake.intrusion, fake.lagReads = asserted, 3
	req, out := request(t, address, caFile, map[string]any{uniform.ParamState: stateReset})

	output := finish(t, req, out, rearmWithin(t, req, 5*time.Second))

	want := "bmc1: intrusion sensor re-armed\nbmc1: chassis intrusion Normal (sensor 170, re-arm Manual)\n"
	if output != want || strings.Join(fake.changes, "\n") != reArmPatch {
		t.Fatalf("intrusion reset = %q, changes %v; want\n%s", output, fake.changes, want)
	}

	// Already Normal: nothing is sent.
	req, out = request(t, address, caFile, map[string]any{uniform.ParamState: stateReset})

	output = finish(t, req, out, rearmWithin(t, req, 5*time.Second))
	if output != "bmc1: chassis intrusion Normal (sensor 170, re-arm Manual)\n" || len(fake.changes) != 1 {
		t.Fatalf("intrusion reset when Normal = %q, changes %v", output, fake.changes)
	}
}

func TestIntrusionResetOfAChassisStillOpenFails(t *testing.T) {
	t.Parallel()

	fake, address, caFile := newFake(t)
	fake.intrusion, fake.stillOpen = asserted, true
	req, _ := request(t, address, caFile, map[string]any{uniform.ParamState: stateReset})

	err := rearmWithin(t, req, 50*time.Millisecond)
	if err == nil || !errors.Is(err, errUnexpected) || !strings.Contains(err.Error(), "reads "+asserted) {
		t.Fatalf("reset of a chassis still open error = %v; want it to say the sensor stays asserted", err)
	}
}

func TestIntrusionRefusesBadStatesAndChassisWithoutSensor(t *testing.T) {
	t.Parallel()

	_, address, caFile := newFake(t)
	req, _ := request(t, address, caFile, nil)

	err := intrusion(t.Context(), req)
	if !errors.Is(err, errUnsupported) {
		t.Fatalf("intrusion of a chassis without the sensor error = %v; want errUnsupported", err)
	}

	req, _ = request(t, "192.0.2.30", "", map[string]any{uniform.ParamState: "clear"})

	err = intrusion(t.Context(), req)
	if !errors.Is(err, action.ErrArguments) {
		t.Fatalf("intrusion state=clear error = %v; want ErrArguments", err)
	}
}

func TestIntrusionNeedsAdminAccessToReset(t *testing.T) {
	t.Parallel()

	spec := intrusionSpec()
	show, reset := action.NewArgs(), action.NewArgs()
	reset.Set(uniform.ParamState, stateReset)

	if spec.Needs(show) != config.LevelRead || spec.Needs(reset) != config.LevelAdmin {
		t.Fatalf("intrusion needs %s to show and %s to reset", spec.Needs(show), spec.Needs(reset))
	}
}

func TestSensorsRaiseTheIntrusion(t *testing.T) {
	t.Parallel()

	fake, address, caFile := newFake(t)
	fake.intrusion = asserted
	req, out := request(t, address, caFile, nil)

	output := finish(t, req, out, sensors(t.Context(), req))
	if !strings.Contains(output, "\nchassis intrusion HardwareIntrusion (sensor 170, re-arm Manual)\n") ||
		!strings.HasSuffix(output, "; chassis intrusion HardwareIntrusion\n") {
		t.Fatalf("sensors with an intrusion = %q", output)
	}
}
