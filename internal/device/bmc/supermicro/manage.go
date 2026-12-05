package supermicro

import (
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
	"github.com/inode64/netbrida/internal/device/passwd"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/transport/snmpclient"
)

const (
	interfacesPath  = "/redfish/v1/Managers/1/EthernetInterfaces"
	protocolPath    = "/redfish/v1/Managers/1/NetworkProtocol"
	systemPath      = "/redfish/v1/Systems/1"
	accountService  = "/redfish/v1/AccountService"
	accountsPath    = "/redfish/v1/AccountService/Accounts"
	managersPrefix  = "/redfish/v1/Managers/"
	redfishPrefix   = "/redfish/"
	resetAction     = "#Manager.Reset"
	gracefulRestart = "GracefulRestart"
	forceRestart    = "ForceRestart"
	resetDown       = 5 * time.Minute
	resetBack       = 15 * time.Minute
	snmpTimeout     = 3 * time.Second
	ticksPerSecond  = 100
	secondsPerDay   = 24 * 60 * 60
	secondsPerHour  = 60 * 60
	secondsPerMin   = 60
	// hrSystemUptime is how long the BMC system has run; sysUpTime, how long its agent has.
	hrSystemUptime = ".1.3.6.1.2.1.25.1.1.0"
	sysUpTime      = ".1.3.6.1.2.1.1.3.0"
)

// port is one BMC interface as Redfish describes it; fields match the schema names without tags.
type port struct {
	ID               string
	MACAddress       string
	LinkStatus       string
	Status           struct{ State string }
	FullDuplex       *bool
	InterfaceEnabled *bool
	IPv4Addresses    []address
	SpeedMbps        int
}

// protocol is one service of NetworkProtocol.
type protocol struct {
	ProtocolEnabled *bool
	Port            int
}

func interfaces(ctx context.Context, req *action.Request) error {
	client, err := newRedfish(req)
	if err != nil {
		return err
	}

	paths, err := client.members(ctx, interfacesPath)
	if err != nil {
		return err
	}

	ports := make([]uniform.Port, 0, len(paths))

	for _, path := range paths {
		current := new(port)

		err = client.get(ctx, path, current)
		if err != nil {
			return err
		}

		ports = append(ports, current.uniform())
	}

	return uniform.PrintPorts(req, ports)
}

func (p *port) uniform() uniform.Port {
	speed := ""
	if p.SpeedMbps > 0 {
		speed = strconv.Itoa(p.SpeedMbps) + "M"
		if p.FullDuplex != nil && *p.FullDuplex {
			speed += " full"
		} else if p.FullDuplex != nil {
			speed += " half"
		}
	}

	parts := make([]string, 0, 1+len(p.IPv4Addresses))
	parts = append(parts, "MAC "+p.MACAddress)

	for _, item := range p.IPv4Addresses {
		parts = append(parts, "IPv4 "+item.Address+" ("+item.AddressOrigin+")")
	}

	return uniform.Port{Name: p.ID, Status: p.status(), Speed: speed, Description: strings.Join(parts, ", ")}
}

// status reads LinkStatus where the firmware reports it; older firmware only tells whether the interface is
// enabled and its speed.
func (p *port) status() string {
	if (p.InterfaceEnabled != nil && !*p.InterfaceEnabled) || p.Status.State == "Disabled" {
		return uniform.StatusDisabled
	}

	switch p.LinkStatus {
	case "LinkUp":
		return uniform.StatusUp
	case "LinkDown", "NoLink":
		return uniform.StatusDown
	}

	if p.SpeedMbps > 0 {
		return uniform.StatusUp
	}

	return uniform.StatusDown
}

func uptime(ctx context.Context, req *action.Request) error {
	return showUptime(ctx, req, snmpUptime)
}

// showUptime reads name, model and firmware by Redfish, which has no uptime, and the uptime with readUptime.
func showUptime(ctx context.Context, req *action.Request,
	readUptime func(context.Context, *action.Request) (string, error),
) error {
	client, err := newRedfish(req)
	if err != nil {
		return err
	}

	var manager struct{ FirmwareVersion, Model string }

	err = client.get(ctx, managerPath, &manager)
	if err != nil {
		return err
	}

	var system struct{ Manufacturer, Model string }

	err = client.get(ctx, systemPath, &system)
	if err != nil {
		return err
	}

	current, err := client.ethernet(ctx)
	if err != nil {
		return err
	}

	running, err := readUptime(ctx, req)
	if err != nil {
		running = "not reported: " + err.Error()
	}

	model := strings.TrimSpace(system.Manufacturer + " " + system.Model)
	if manager.Model != "" {
		model += ", BMC " + manager.Model
	}

	uniform.PrintSystem(req, uniform.System{
		Name: current.HostName, Model: model, Firmware: manager.FirmwareVersion, Uptime: running,
	})

	return nil
}

func snmpUptime(ctx context.Context, req *action.Request) (string, error) {
	community, err := req.Community()
	if err != nil {
		return "", err
	}

	client := snmpclient.New(req.Address(), &snmpclient.Options{
		Community: community, Timeout: snmpTimeout, Retries: 1, Port: 0,
	})

	variables, err := client.Get(ctx, hrSystemUptime, sysUpTime)
	if err != nil {
		return "", fmt.Errorf("by SNMP: %w", err)
	}

	return uptimeText(variables)
}

// uptimeText prefers the system uptime to the agent's, which restarts with the agent.
func uptimeText(variables []snmpclient.Variable) (string, error) {
	for _, oid := range []string{hrSystemUptime, sysUpTime} {
		for _, variable := range variables {
			if variable.OID != strings.TrimPrefix(oid, ".") {
				continue
			}

			ticks, err := strconv.ParseInt(variable.Value, 10, 64)
			if err != nil {
				return "", fmt.Errorf("%w: uptime %q", errUnexpected, variable.Value)
			}

			return duration(ticks / ticksPerSecond), nil
		}
	}

	return "", fmt.Errorf("%w: the SNMP agent has no uptime", errUnexpected)
}

func duration(seconds int64) string {
	days := seconds / secondsPerDay
	clock := fmt.Sprintf("%02d:%02d:%02d", seconds%secondsPerDay/secondsPerHour,
		seconds%secondsPerHour/secondsPerMin, seconds%secondsPerMin)

	switch days {
	case 0:
		return clock
	case 1:
		return "1 day, " + clock
	default:
		return fmt.Sprintf("%d days, %s", days, clock)
	}
}

// password changes the password of the configured user by Redfish, which keeps it at once.
func password(ctx context.Context, req *action.Request) error {
	return passwd.Change(ctx, req, &device{req: req})
}

type device struct {
	req *action.Request
}

//nolint:ireturn // passwd.Change works with any device type.
func (d *device) Login(ctx context.Context, password string) (passwd.Session, error) {
	client := newRedfishAs(d.req, d.req.User(), password)

	var service struct{ MinPasswordLength, MaxPasswordLength int }

	err := client.get(ctx, accountService, &service)
	if err != nil {
		return nil, err
	}

	return &session{client: client, minimum: service.MinPasswordLength, maximum: service.MaxPasswordLength}, nil
}

func (*device) Refused(err error) bool { return errors.Is(err, errRefused) }

type session struct {
	client           *redfish
	minimum, maximum int
}

// Change patches the account of user, found by its UserName, with the ETag when the firmware gives one.
func (s *session) Change(ctx context.Context, user, _, next string) error {
	if (s.minimum > 0 && len(next) < s.minimum) || (s.maximum > 0 && len(next) > s.maximum) {
		return fmt.Errorf("%w: the BMC takes passwords of %d to %d characters", action.ErrArguments,
			s.minimum, s.maximum)
	}

	paths, err := s.client.members(ctx, accountsPath)
	if err != nil {
		return err
	}

	for _, path := range paths {
		response, err := s.client.fetch(ctx, path)
		if err != nil {
			return err
		}

		var account struct{ UserName string }

		err = decode(response.Body, &account)
		if err != nil {
			return err
		}

		if account.UserName == user {
			return s.client.send(ctx, http.MethodPatch, path, map[string]string{"Password": next},
				response.Header.Get("ETag"))
		}
	}

	return fmt.Errorf("%w: no account %q in %s", errUnexpected, user, accountsPath)
}

// Save does nothing: the BMC keeps the password as soon as it takes it.
func (*session) Save(context.Context) error { return nil }

// Close does nothing: Redfish with basic authentication keeps no session.
func (*session) Close(context.Context) error { return nil }

func reboot(ctx context.Context, req *action.Request) error {
	return resetBMC(ctx, req, func(ctx context.Context) error {
		err := waitReboot(ctx, req, resetDown, resetBack)
		if err != nil {
			return err
		}

		return report(ctx, req)
	})
}

// resetBMC asks Manager.Reset to restart the BMC and waits with wait. It never uses the other reset actions
// of the manager, which restore factory settings.
func resetBMC(ctx context.Context, req *action.Request, wait func(context.Context) error) error {
	client, err := newRedfish(req)
	if err != nil {
		return err
	}

	target, kind, err := client.resetTarget(ctx)
	if err != nil {
		return err
	}

	listed := kind != ""
	if !listed {
		kind = gracefulRestart
	}

	err = client.send(ctx, http.MethodPost, target, map[string]string{resetTypeField: kind}, "")
	// Firmware that lists no reset types may refuse the field too; the action then takes an empty body.
	if !listed && errors.Is(err, errBadRequest) {
		kind = "no ResetType"
		err = client.send(ctx, http.MethodPost, target, map[string]string{}, "")
	}

	if err != nil {
		return err
	}

	req.Printf("%s %s: BMC reset requested (%s)", time.Now().Format(time.TimeOnly), req.Name, kind)

	return wait(ctx)
}

// resetTarget returns the Manager.Reset target and the restart type to send: graceful when allowed, forced
// when only that is, and empty when the firmware lists none.
func (r *redfish) resetTarget(ctx context.Context) (string, string, error) {
	var manager struct{ Actions map[string]json.RawMessage }

	err := r.get(ctx, managerPath, &manager)
	if err != nil {
		return "", "", err
	}

	var reset map[string]json.RawMessage

	err = decode(manager.Actions[resetAction], &reset)
	if err != nil {
		return "", "", fmt.Errorf("%w: no %s: %w", errUnsupported, resetAction, err)
	}

	var target string

	err = decode(reset["target"], &target)
	if err != nil || !strings.HasPrefix(target, managersPrefix) {
		return "", "", fmt.Errorf("%w: %s has no target under %s", errUnexpected, resetAction, managersPrefix)
	}

	var allowed []string

	values, listed := reset["ResetType@Redfish.AllowableValues"]
	if !listed {
		return target, "", nil
	}

	err = decode(values, &allowed)
	if err != nil {
		return "", "", err
	}

	for _, kind := range []string{gracefulRestart, forceRestart} {
		if slices.Contains(allowed, kind) {
			return target, kind, nil
		}
	}

	return "", "", fmt.Errorf("%w: %s allows only %v", errUnsupported, resetAction, allowed)
}

func snmp(ctx context.Context, req *action.Request) error {
	state, err := uniform.State(req)
	if err != nil {
		return err
	}

	client, err := newRedfish(req)
	if err != nil {
		return err
	}

	current, err := client.snmpState(ctx)
	if err != nil {
		return err
	}

	if state != uniform.StateShow && current.enabled != (state == uniform.StateEnable) {
		err = client.setSNMP(ctx, current, state == uniform.StateEnable)
		if err != nil {
			return err
		}

		current, err = client.snmpState(ctx)
		if err != nil {
			return err
		}

		if current.enabled != (state == uniform.StateEnable) {
			return fmt.Errorf("%w: the BMC took the change but kept SNMP %s", errUnexpected, current)
		}
	}

	req.Printf("%s: SNMP %s", req.Name, current)

	return nil
}

// snmpSettings is where the BMC keeps the SNMP switch: NetworkProtocol, the Supermicro SNMP resource, or
// both.
type snmpSettings struct {
	protocol     *protocol
	protocolETag string
	oemPath      string
	oemETag      string
	enabled      bool
}

func (s *snmpSettings) String() string {
	text := "disabled"
	if s.enabled {
		text = "enabled"
	}

	if s.protocol != nil && s.protocol.Port > 0 {
		text += fmt.Sprintf(" (UDP port %d)", s.protocol.Port)
	}

	return text
}

func (r *redfish) snmpState(ctx context.Context) (*snmpSettings, error) {
	settings := new(snmpSettings)

	response, err := r.fetch(ctx, protocolPath)
	if err != nil {
		return nil, err
	}

	var services map[string]json.RawMessage

	err = decode(response.Body, &services)
	if err != nil {
		return nil, err
	}

	if raw, found := services["SNMP"]; found {
		settings.protocol = new(protocol)
		settings.protocolETag = response.Header.Get("ETag")

		err = decode(raw, settings.protocol)
		if err != nil {
			return nil, err
		}
	}

	settings.oemPath, err = r.oemSNMP(ctx)
	if err != nil {
		return nil, err
	}

	var oem struct{ SnmpEnabled *bool }

	if settings.oemPath != "" {
		response, err = r.fetch(ctx, settings.oemPath)
		if err == nil {
			settings.oemETag = response.Header.Get("ETag")
			err = decode(response.Body, &oem)
		}

		if err != nil {
			return nil, err
		}
	}

	switch {
	case settings.protocol != nil && settings.protocol.ProtocolEnabled != nil:
		settings.enabled = *settings.protocol.ProtocolEnabled
	case oem.SnmpEnabled != nil:
		settings.enabled = *oem.SnmpEnabled
	default:
		return nil, fmt.Errorf("%w: neither NetworkProtocol nor the Supermicro resources have SNMP", errUnsupported)
	}

	return settings, nil
}

// oemSNMP returns the path of the Supermicro SNMP resource, empty when the firmware has none.
func (r *redfish) oemSNMP(ctx context.Context) (string, error) {
	var manager struct {
		Oem struct {
			Supermicro map[string]json.RawMessage
		}
	}

	err := r.get(ctx, managerPath, &manager)
	if err != nil {
		return "", err
	}

	var link map[string]string

	raw, found := manager.Oem.Supermicro["SNMP"]
	if !found || decode(raw, &link) != nil || !strings.HasPrefix(link["@odata.id"], redfishPrefix) {
		return "", nil //nolint:nilerr // A resource the firmware lacks, not a failure.
	}

	return link["@odata.id"], nil
}

// setSNMP patches NetworkProtocol, keeping the port, and falls back to the Supermicro resource when the
// firmware refuses that or ignores it.
func (r *redfish) setSNMP(ctx context.Context, current *snmpSettings, enable bool) error {
	oem := map[string]bool{"SnmpEnabled": enable}
	if current.protocol == nil {
		return r.send(ctx, http.MethodPatch, current.oemPath, oem, current.oemETag)
	}

	body := map[string]any{"ProtocolEnabled": enable}
	if current.protocol.Port > 0 {
		body["Port"] = current.protocol.Port
	}

	err := r.send(ctx, http.MethodPatch, protocolPath, map[string]any{"SNMP": body}, current.protocolETag)
	if current.oemPath == "" {
		return err
	}

	if err == nil {
		after, readErr := r.snmpState(ctx)
		if readErr != nil || after.enabled == enable {
			return readErr
		}
	}

	return r.send(ctx, http.MethodPatch, current.oemPath, oem, current.oemETag)
}

// members returns the member paths of a Redfish collection.
func (r *redfish) members(ctx context.Context, path string) ([]string, error) {
	var collection struct{ Members []map[string]json.RawMessage }

	err := r.get(ctx, path, &collection)
	if err != nil {
		return nil, err
	}

	paths := make([]string, 0, len(collection.Members))

	for _, member := range collection.Members {
		var target string

		err = decode(member["@odata.id"], &target)
		if err != nil || !strings.HasPrefix(target, redfishPrefix) {
			return nil, fmt.Errorf("%w: a member of %s has no Redfish path", errUnexpected, path)
		}

		paths = append(paths, target)
	}

	return paths, nil
}
