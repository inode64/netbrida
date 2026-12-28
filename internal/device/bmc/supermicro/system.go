package supermicro

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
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

// The server side of the BMC: its event log, power, identify light and clock, all by Redfish.
const (
	paramLimit      = "limit"
	paramForce      = "force"
	logServicesPath = systemPath + "/LogServices"
	chassisPath     = "/redfish/v1/Chassis/1"
	systemReset     = "#ComputerSystem.Reset"
	resetTypeField  = "ResetType"
	allowableTypes  = resetTypeField + "@Redfish.AllowableValues"
	powerOn         = "On"
	powerOff        = "Off"
	forceOff        = "ForceOff"
	ledField        = "IndicatorLED"
	locationField   = "LocationIndicatorActive"
	lightBlinking   = "Blinking"
	defaultEvents   = 50
	// pageLimit bounds the pages of a log read, against a collection whose next link never ends.
	pageLimit = 100
)

// Power and identify states the functions take.
const (
	stateOn    = "on"
	stateOff   = "off"
	stateCycle = "cycle"
	stateBlink = "blink"
)

var errPowerState = errors.New("the server is not in the power state the request needs")

// systemSpecs are the functions on the server the BMC manages.
func systemSpecs() []*action.Spec {
	return []*action.Spec{
		{
			Run:      events,
			Kind:     config.KindBMC,
			Name:     "events",
			Families: families(),
			Change:   nil,
			Level:    config.LevelRead,
			Summary: "Show the system event log (SEL) by Redfish, read only: time, severity and message of the " +
				"newest entries, oldest first.",
			Params: []action.Param{{
				Name: paramLimit, Type: action.Integer, Required: false,
				Description: "Newest entries to show (default 50; 0 shows all).",
			}},
		},
		{
			Run: power, Kind: config.KindBMC, Name: "power", Families: families(), Level: config.LevelRead,
			Change: uniform.ChangeUnlessShow(config.LevelAdmin),
			Summary: "Show the power state of the server, or turn it on, off or cycle it by Redfish " +
				"ComputerSystem.Reset and wait for the new state. off asks the operating system to shut down " +
				"(GracefulShutdown) and waits up to 5 minutes; with force it cuts the power at once. cycle cuts " +
				"the power and turns it back on without shutting the system down. reboot restarts only the BMC.",
			Params: []action.Param{
				{
					Name: uniform.ParamState, Type: action.String, Required: false,
					Description: "show (default), on, off or cycle.",
				},
				{
					Name: paramForce, Type: action.Boolean, Required: false,
					Description: "With off, cut the power instead of asking the system to shut down.",
				},
			},
		},
		{
			Run: uid, Kind: config.KindBMC, Name: "uid", Families: families(), Level: config.LevelRead,
			Change: uniform.ChangeUnlessShow(config.LevelWrite),
			Summary: "Show the identify (UID) light of the server, or make it blink, light or go off by " +
				"Redfish, to find the machine in the rack. It stays as set until changed again.",
			Params: []action.Param{{
				Name: uniform.ParamState, Type: action.String, Required: false,
				Description: "show (default), blink, on or off.",
			}},
		},
		uniform.ClockSpec(config.KindBMC, families(), " Supermicro BMCs: DateTime of the Redfish manager, "+
			"with its UTC offset.", clock),
	}
}

func clock(ctx context.Context, req *action.Request) error {
	client, err := newRedfish(req)
	if err != nil {
		return err
	}

	reading, err := uniform.ReadClock(ctx, func(ctx context.Context) (uniform.Answer, error) {
		var manager struct{ DateTime string }

		readErr := client.get(ctx, managerPath, &manager)
		if readErr != nil {
			return uniform.Answer{}, readErr
		}

		value, readErr := time.Parse(time.RFC3339, manager.DateTime)
		if readErr != nil {
			return uniform.Answer{}, fmt.Errorf("%w: DateTime %q of the manager", errUnsupported, manager.DateTime)
		}

		return uniform.Answer{Time: value, Shown: "DateTime " + manager.DateTime, Note: "", Zoned: true}, nil
	})
	if err != nil {
		return err
	}

	uniform.PrintClock(req, &reading)

	return nil
}

// logEntry is one entry of a Redfish log; fields match the schema names without tags, as encoding/json
// ignores case.
type logEntry struct {
	ID, Created, Severity, Message, SensorType, EntryCode string
}

func events(ctx context.Context, req *action.Request) error {
	limit := defaultEvents
	if req.Args.Has(paramLimit) {
		limit = req.Args.Int(paramLimit)
	}

	if limit < 0 {
		return fmt.Errorf("%w: limit must be 0 or more", action.ErrArguments)
	}

	client, err := newRedfish(req)
	if err != nil {
		return err
	}

	path, err := client.eventLog(ctx)
	if err != nil {
		return err
	}

	entries, err := client.entries(ctx, path)
	if err != nil {
		return err
	}

	total := len(entries)
	if limit > 0 && total > limit {
		entries = entries[total-limit:]
	}

	req.Printf("%s: %d of %d entries of %s", req.Name, len(entries), total, path)

	return printEntries(req, entries)
}

// eventLog finds the entries of the system event log: the log service of the system whose type is SEL, else
// its only one.
func (r *redfish) eventLog(ctx context.Context) (string, error) {
	paths, err := r.members(ctx, logServicesPath)
	if err != nil {
		return "", err
	}

	type service struct {
		ID, LogEntryType string
		Entries          json.RawMessage
	}

	var chosen []service

	for _, path := range paths {
		current := new(service)

		err = r.get(ctx, path, current)
		if err != nil {
			return "", err
		}

		if strings.EqualFold(current.LogEntryType, "SEL") || strings.Contains(strings.ToUpper(current.ID), "SEL") {
			chosen = append([]service{*current}, chosen...)
		} else if len(paths) == 1 {
			chosen = append(chosen, *current)
		}
	}

	if len(chosen) == 0 {
		return "", fmt.Errorf("%w: no SEL among the log services of %s", errUnsupported, logServicesPath)
	}

	entries := link(chosen[0].Entries)
	if entries == "" {
		return "", fmt.Errorf("%w: the log service %s has no Entries", errUnexpected, chosen[0].ID)
	}

	return entries, nil
}

// link returns the Redfish path of a {"@odata.id": ...} reference, empty when it holds none.
func link(raw json.RawMessage) string {
	var reference map[string]json.RawMessage

	var target string

	if decode(raw, &reference) != nil || decode(reference[odataID], &target) != nil ||
		!strings.HasPrefix(target, redfishPrefix) {
		return ""
	}

	return target
}

// entries reads every page of a log, oldest first.
func (r *redfish) entries(ctx context.Context, path string) ([]logEntry, error) {
	var all []logEntry

	for page := 0; path != ""; page++ {
		if page == pageLimit {
			return nil, fmt.Errorf("%w: %s has more than %d pages", errUnexpected, path, pageLimit)
		}

		found, next, err := r.page(ctx, path)
		if err != nil {
			return nil, err
		}

		all, path = append(all, found...), next
	}

	slices.SortStableFunc(all, func(left, right logEntry) int {
		return cmp.Or(compareCreated(left.Created, right.Created), compareID(left.ID, right.ID))
	})

	return all, nil
}

// page reads one page of a log, fetching entries it only links to, and the path of the next page, empty on
// the last.
func (r *redfish) page(ctx context.Context, path string) ([]logEntry, string, error) {
	var collection map[string]json.RawMessage

	var members []json.RawMessage

	err := r.get(ctx, path, &collection)
	if err == nil {
		err = decode(collection["Members"], &members)
	}

	if err != nil {
		return nil, "", err
	}

	found := make([]logEntry, 0, len(members))

	for _, raw := range members {
		entry := new(logEntry)

		err = decode(raw, entry)
		// A collection may only link to its entries.
		if target := link(raw); err == nil && entry.Created == "" && entry.Message == "" && target != "" {
			err = r.get(ctx, target, entry)
		}

		if err != nil {
			return nil, "", err
		}

		found = append(found, *entry)
	}

	raw, linked := collection["Members@odata.nextLink"]
	if !linked {
		return found, "", nil
	}

	var next string

	err = decode(raw, &next)
	if err != nil || !strings.HasPrefix(next, redfishPrefix) {
		return nil, "", fmt.Errorf("%w: the next page of %s is not a Redfish path", errUnexpected, path)
	}

	return found, next, nil
}

// compareCreated orders timestamps by time where both parse; Supermicro writes them with their offset.
func compareCreated(left, right string) int {
	leftTime, leftErr := time.Parse(time.RFC3339, left)
	rightTime, rightErr := time.Parse(time.RFC3339, right)

	if leftErr != nil || rightErr != nil {
		return strings.Compare(left, right)
	}

	return leftTime.Compare(rightTime)
}

func compareID(left, right string) int {
	leftNumber, leftErr := strconv.Atoi(left)
	rightNumber, rightErr := strconv.Atoi(right)

	if leftErr != nil || rightErr != nil {
		return strings.Compare(left, right)
	}

	return cmp.Compare(leftNumber, rightNumber)
}

func printEntries(req *action.Request, entries []logEntry) error {
	rows := make([][]string, 0, 1+len(entries))
	rows = append(rows, []string{"ID", "CREATED", "SEVERITY", "MESSAGE"})

	for _, entry := range entries {
		message := strings.Join(strings.Fields(entry.Message), " ")
		if detail := strings.TrimSpace(entry.SensorType + " " + entry.EntryCode); detail != "" &&
			!strings.Contains(message, detail) {
			message = strings.TrimSpace(message + " (" + detail + ")")
		}

		rows = append(rows, []string{entry.ID, entry.Created, entry.Severity, message})
	}

	return uniform.PrintTable(req, rows)
}

// powerWait paces the wait for a power change; tests shorten it.
type powerWait struct {
	poll, on, graceful, force, gap time.Duration
}

const (
	powerPoll  = 5 * time.Second
	onLimit    = 2 * time.Minute
	offLimit   = 5 * time.Minute
	forceLimit = time.Minute
	// cycleGap is the time off between cutting the power and turning it on, so the supplies drain.
	cycleGap = 10 * time.Second
)

func defaultPowerWait() powerWait {
	return powerWait{poll: powerPoll, on: onLimit, graceful: offLimit, force: forceLimit, gap: cycleGap}
}

func power(ctx context.Context, req *action.Request) error {
	return powerWith(ctx, req, defaultPowerWait())
}

func powerWith(ctx context.Context, req *action.Request, wait powerWait) error {
	state := req.Args.String(uniform.ParamState)
	if !slices.Contains([]string{"", uniform.StateShow, stateOn, stateOff, stateCycle}, state) {
		return fmt.Errorf("%w: state must be show, on, off or cycle, not %q", action.ErrArguments, state)
	}

	if req.Args.Bool(paramForce) && state != stateOff {
		return fmt.Errorf("%w: force only goes with off", action.ErrArguments)
	}

	client, err := newRedfish(req)
	if err != nil {
		return err
	}

	current, err := client.system(ctx)
	if err != nil {
		return err
	}

	switch state {
	case stateOn:
		err = client.powerOn(ctx, req, current, wait)
	case stateOff:
		err = client.powerOff(ctx, req, current, wait)
	case stateCycle:
		err = client.powerCycle(ctx, req, current, wait)
	default:
		types := "not listed"
		if current.allowed != nil {
			types = strings.Join(current.allowed, ", ")
		}

		req.Printf("%s: power %s (reset types: %s)", req.Name, current.PowerState, types)
	}

	return err
}

// system is the server as Redfish describes it, with the target and types of ComputerSystem.Reset.
type system struct {
	PowerState string
	target     string
	allowed    []string
}

func (r *redfish) system(ctx context.Context) (*system, error) {
	var raw struct {
		Actions    map[string]json.RawMessage
		PowerState string
	}

	err := r.get(ctx, systemPath, &raw)
	if err != nil {
		return nil, err
	}

	var reset map[string]json.RawMessage

	current := &system{PowerState: raw.PowerState, target: "", allowed: nil}

	if decode(raw.Actions[systemReset], &reset) != nil ||
		decode(reset["target"], &current.target) != nil || !strings.HasPrefix(current.target, systemPath) {
		return nil, fmt.Errorf("%w: no %s under %s", errUnsupported, systemReset, systemPath)
	}

	if values, listed := reset[allowableTypes]; listed {
		err = decode(values, &current.allowed)
		if err != nil {
			return nil, err
		}
	}

	return current, nil
}

// pick returns the first of kinds the firmware allows; a firmware that lists none is taken to allow the first.
func (s *system) pick(kinds ...string) (string, error) {
	for _, kind := range kinds {
		if s.allowed == nil || slices.Contains(s.allowed, kind) {
			return kind, nil
		}
	}

	return "", fmt.Errorf("%w: %s allows only %v, not %v", errUnsupported, systemReset, s.allowed, kinds)
}

func (r *redfish) powerOn(ctx context.Context, req *action.Request, current *system, wait powerWait) error {
	if current.PowerState == powerOn {
		req.Printf("%s: the server is already on; nothing sent", req.Name)

		return nil
	}

	return r.reset(ctx, req, current, powerOn, wait.on, wait.poll, powerOn, "ForceOn")
}

func (r *redfish) powerOff(ctx context.Context, req *action.Request, current *system, wait powerWait) error {
	if current.PowerState == powerOff {
		req.Printf("%s: the server is already off; nothing sent", req.Name)

		return nil
	}

	if req.Args.Bool(paramForce) {
		return r.reset(ctx, req, current, powerOff, wait.force, wait.poll, forceOff)
	}

	err := r.reset(ctx, req, current, powerOff, wait.graceful, wait.poll, "GracefulShutdown")
	if errors.Is(err, errPowerState) {
		return fmt.Errorf("%w; the operating system did not shut down: off with force cuts the power", err)
	}

	return err
}

// powerCycle uses PowerCycle where the firmware has it, else cuts the power, waits for the server to be off
// and turns it on again, as ipmitool chassis power cycle does.
func (r *redfish) powerCycle(ctx context.Context, req *action.Request, current *system, wait powerWait) error {
	if current.PowerState != powerOn {
		return fmt.Errorf("%w: the server is %s; on turns it on", errPowerState, current.PowerState)
	}

	// The server is on before and after a PowerCycle, and the time off may fall between two reads: the
	// state after it proves nothing, so it is shown, not waited for.
	if current.allowed == nil || slices.Contains(current.allowed, "PowerCycle") {
		_, err := r.request(ctx, req, current, "PowerCycle")
		if err == nil {
			err = sleep.For(ctx, wait.gap)
		}

		if err != nil {
			return err
		}

		after, err := r.system(ctx)
		if err != nil {
			return err
		}

		req.Printf("%s: power %s %s later", req.Name, after.PowerState, wait.gap)

		return nil
	}

	return r.offAndOn(ctx, req, current, wait)
}

// offAndOn cuts the power and turns it on again. Once the power is cut nothing else would turn it on, so a
// cancelled run or a lost answer does not stop the rest.
func (r *redfish) offAndOn(ctx context.Context, req *action.Request, current *system, wait powerWait) error {
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), wait.force+wait.gap+wait.on)
	defer cancel()

	kind, offErr := r.request(ctx, req, current, forceOff)
	// A refusal leaves the server on; after any other error the BMC may have cut the power.
	if errors.Is(offErr, errUnsupported) || errors.Is(offErr, errUnexpected) || errors.Is(offErr, errBadRequest) {
		return offErr
	}

	awaitErr := r.await(ctx, req, kind, powerOff, wait.force, wait.poll)
	if offErr == nil {
		offErr = awaitErr
	}

	err := sleep.For(ctx, wait.gap)
	if err == nil {
		err = r.reset(ctx, req, current, powerOn, wait.on, wait.poll, powerOn, "ForceOn")
	}

	if err != nil {
		err = fmt.Errorf("the server may be left off: %w", err)
	}

	return errors.Join(offErr, err)
}

// reset sends the first allowed of kinds and waits up to limit for the server to reach want.
func (r *redfish) reset(ctx context.Context, req *action.Request, current *system, want string,
	limit, poll time.Duration, kinds ...string,
) error {
	kind, err := r.request(ctx, req, current, kinds...)
	if err != nil {
		return err
	}

	return r.await(ctx, req, kind, want, limit, poll)
}

// request sends the first allowed of kinds, which it returns.
func (r *redfish) request(ctx context.Context, req *action.Request, current *system, kinds ...string,
) (string, error) {
	kind, err := current.pick(kinds...)
	if err != nil {
		return "", err
	}

	err = r.send(ctx, http.MethodPost, current.target, map[string]string{resetTypeField: kind}, "")
	if err != nil {
		return "", err
	}

	req.Printf("%s %s: %s requested", time.Now().Format(time.TimeOnly), req.Name, kind)

	return kind, nil
}

// await waits up to limit for the server to reach want after a request of kind.
func (r *redfish) await(ctx context.Context, req *action.Request, kind, want string, limit, poll time.Duration,
) error {
	start := time.Now()

	for {
		after, err := r.system(ctx)
		if err != nil {
			return err
		}

		if after.PowerState == want {
			req.Printf("%s: power %s (%s later)", req.Name, want, time.Since(start).Round(time.Second))

			return nil
		}

		if time.Since(start) > limit {
			return fmt.Errorf("%w: still %s %s after %s", errPowerState, after.PowerState, kind, limit)
		}

		err = sleep.For(ctx, poll)
		if err != nil {
			return err
		}
	}
}

// indicator is where the firmware keeps the identify light: IndicatorLED (Lit, Blinking, Off) or the newer
// LocationIndicatorActive, which only blinks.
type indicator struct {
	path, field, etag, value string
}

func uid(ctx context.Context, req *action.Request) error {
	state := req.Args.String(uniform.ParamState)
	if !slices.Contains([]string{"", uniform.StateShow, stateBlink, stateOn, stateOff}, state) {
		return fmt.Errorf("%w: state must be show, blink, on or off, not %q", action.ErrArguments, state)
	}

	client, err := newRedfish(req)
	if err != nil {
		return err
	}

	light, err := client.indicator(ctx)
	if err != nil {
		return err
	}

	if state != "" && state != uniform.StateShow {
		before := light.value

		err = client.setIndicator(ctx, req, light, state)
		if err != nil {
			return err
		}

		light, err = client.indicator(ctx)
		if err != nil {
			return err
		}

		if light.value == before && light.value != light.wanted(state) {
			return fmt.Errorf("%w: the BMC took the change but kept the UID %s", errUnexpected, light.value)
		}
	}

	req.Printf("%s: UID %s (%s %s)", req.Name, light.value, light.path, light.field)

	return nil
}

// indicator reads the light of the system, else of the chassis.
func (r *redfish) indicator(ctx context.Context) (*indicator, error) {
	for _, path := range []string{systemPath, chassisPath} {
		response, err := r.fetch(ctx, path)
		if err != nil {
			return nil, err
		}

		var fields struct {
			LocationIndicatorActive *bool
			IndicatorLED            string
		}

		err = decode(response.Body, &fields)
		if err != nil {
			return nil, err
		}

		light := &indicator{path: path, field: "", etag: etagOf(response), value: fields.IndicatorLED}

		switch {
		case fields.IndicatorLED != "":
			light.field = ledField
		case fields.LocationIndicatorActive != nil:
			light.field, light.value = locationField, powerOff
			if *fields.LocationIndicatorActive {
				light.value = lightBlinking
			}
		default:
			continue
		}

		return light, nil
	}

	return nil, fmt.Errorf("%w: neither %s nor %s has %s or %s", errUnsupported, systemPath, chassisPath,
		ledField, locationField)
}

// wanted is the value the light has once in state.
func (l *indicator) wanted(state string) string {
	switch {
	case state == stateOff:
		return powerOff
	case state == stateOn && l.field == ledField:
		return "Lit"
	default:
		return lightBlinking
	}
}

func (r *redfish) setIndicator(ctx context.Context, req *action.Request, light *indicator, state string) error {
	var value any = light.wanted(state)

	if light.field == locationField {
		value = state != stateOff
		if state == stateOn {
			req.Printf("%s: this firmware only blinks the light (%s)", req.Name, locationField)
		}
	}

	return r.send(ctx, http.MethodPatch, light.path, map[string]any{light.field: value}, light.etag)
}
