package network

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"io"
	"slices"
	"sync/atomic"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/transport/sipclient"
	"github.com/inode64/netbrida/internal/transport/snmpclient"
)

const (
	checkAtOnce = 4
	checkMost   = 16
)

// checkParallel is lower than fleetParallel: each device takes one or two logins.
func checkParallel() parallel { return parallel{fallback: checkAtOnce, most: checkMost} }

func (f *functions) checkSpec() *action.Spec {
	return spec("check", "Check the configured devices you may read, one line each: log in and out of the web "+
		"and of the console with the configured credentials where the family has a login check (the check "+
		"function of each device), and ask the SNMP agent for sysName with the configured community. A web "+
		"without a login check is only probed by TCP; a console without one is left alone, as TP-Link "+
		"switches count bare telnet connections as failed logins. A device that nothing answers for, by web, "+
		"SNMP or, on phones, SIP, is a failure too. The failures follow the table.", f.check,
		slices.Concat(deviceSelection(), []action.Param{
			checkParallel().param("Devices checked"),
		}, reportParams())...,
	)
}

// What check tells of each way to a device.
const (
	stateOK     = "ok"
	checkFailed = "FAILED"
	noAnswer    = "no answer"
)

// verdict is what check found on one device.
type verdict struct {
	family, web, console, snmp string
	// failures are the errors of the logins, as channel: error.
	failures []string
}

func (f *functions) check(ctx context.Context, req *action.Request) error {
	workers, err := checkParallel().workers(req)
	if err != nil {
		return err
	}

	members, err := fleetMembers(req)
	if err != nil {
		return err
	}

	notes := &noter{req: req, notes: []string{}} // JSON shows no notes as [], not null.

	secret, err := selectedCommunity(req, members)
	if err != nil {
		notes.notef("no SNMP community (%v): SNMP is not checked", err)

		secret = ""
	}

	options := &snmpclient.Options{Community: secret, Timeout: fleetTimeout, Retries: 1, Port: 0}
	verdicts := make([]verdict, len(members))

	managed := uniFiReadings(ctx, req, members, uniform.Check)

	var finished atomic.Int64

	forEach(ctx, len(members), workers, func(index int) {
		if device, ok := managed[members[index].name]; ok {
			verdicts[index] = device.verdict(members[index].device.Family)
		} else {
			verdicts[index] = f.verify(ctx, req, members[index], options)
		}

		req.Statusf("check: %d of %d devices", finished.Add(1), len(members))
	})

	if ctx.Err() != nil {
		return fmt.Errorf("check: %w", ctx.Err())
	}

	return printChecks(req, notes, members, verdicts)
}

func (f *functions) verify(ctx context.Context, req *action.Request, item member, options *snmpclient.Options) verdict {
	result := verdict{family: cmp.Or(item.device.Family, noValue), web: "", console: "-", snmp: "-", failures: nil}
	host, port := item.device.HostPort("")

	if options.Community != "" {
		result.snmp = stateOK

		_, err := f.connect(host, options).Get(ctx, sysName)
		if err != nil {
			result.snmp = noAnswer
		}
	}

	// A device whose family is unknown has no login to check: its web page did not answer or tell it.
	family, err := req.FamilyOf(ctx, item.name, item.device)
	if err != nil {
		result.web = f.webState(ctx, host, port)
		result.failures = append(result.failures, "family: "+err.Error())

		return result
	}

	if family != "" {
		result.family = family
	}

	for _, via := range []string{uniform.ViaWeb, uniform.ViaConsole} {
		state := stateOK

		err = login(ctx, req, item.name, via)

		switch {
		case errors.Is(err, action.ErrUnsupported) && via == uniform.ViaWeb:
			state = f.webState(ctx, host, port)
		case errors.Is(err, action.ErrUnsupported):
			state = "-"
		case err != nil:
			state = checkFailed

			result.failures = append(result.failures, via+": "+err.Error())
		}

		if via == uniform.ViaWeb {
			result.web = state
		} else {
			result.console = state
		}
	}

	// Without a login to check nothing has failed yet.
	if result.web == noAnswer && result.console != stateOK && result.snmp != stateOK && len(result.failures) == 0 {
		result.failures = f.silent(ctx, host, item.device)
	}

	return result
}

// silent is the failure of a device that answered neither by web nor by SNMP, but a phone that does by SIP, as
// many have no web.
func (f *functions) silent(ctx context.Context, host string, device *config.Device) []string {
	if device.Type != config.KindPhone {
		return []string{"no answer by web or SNMP"}
	}

	_, err := f.sip(ctx, host, sipclient.PortOr(device.SIP.Port), device.SIP.User)
	if err != nil {
		return []string{"no answer by web, SNMP or SIP"}
	}

	return nil
}

// webState tells whether the web port of a device without a web login check accepts connections.
func (f *functions) webState(ctx context.Context, host, port string) string {
	if open := f.webPort(ctx, host, port); open != "" {
		return "tcp/" + open + " open"
	}

	return noAnswer
}

// login runs the check function of the device through via; its output says nothing the verdict does not.
func login(ctx context.Context, req *action.Request, name, via string) error {
	args := action.NewArgs()
	args.Set(uniform.ParamVia, via)

	return req.Call(ctx, name, uniform.Check, args, io.Discard)
}

// checkDevice is one device of the JSON report of check.
type checkDevice struct {
	Name     string   `json:"name"`
	Type     string   `json:"type"`
	Family   string   `json:"family"`
	Web      string   `json:"web"`
	Console  string   `json:"console"`
	SNMP     string   `json:"snmp"`
	Failures []string `json:"failures"`
}

// checkReport is the JSON report of check.
type checkReport struct {
	Notes    []string      `json:"notes"`
	Devices  []checkDevice `json:"devices"`
	Failures int           `json:"failures"`
}

func printChecks(req *action.Request, notes *noter, members []member, verdicts []verdict) error {
	report := checkReport{Notes: notes.notes, Devices: make([]checkDevice, 0, len(members)), Failures: 0}
	rows := make([][]string, 0, 1+len(members))
	rows = append(rows, []string{headDevice, headType, "FAMILY", "WEB", "CONSOLE", "SNMP"})

	var failures []string

	for index, item := range members {
		result := verdicts[index]

		report.Failures += len(result.failures)
		report.Devices = append(report.Devices, checkDevice{
			Failures: append([]string{}, result.failures...), Name: item.name, Type: string(item.device.Type),
			Family: result.family, Web: result.web, Console: result.console, SNMP: result.snmp,
		})
		rows = append(rows, []string{
			item.name, string(item.device.Type), result.family, result.web, result.console, result.snmp,
		})

		for _, failure := range result.failures {
			failures = append(failures, item.name+" "+failure)
		}
	}

	err := printReport(req, report, rows)
	if err != nil {
		return err
	}

	if !req.Args.Bool(paramJSON) {
		req.Printf("%d devices: %d failures", len(members), len(failures))

		for _, failure := range failures {
			req.Printf("  %s", failure)
		}
	}

	return findings(req, len(failures), "failures")
}
