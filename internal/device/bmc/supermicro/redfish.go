// Package supermicro manages Supermicro BMCs (X10 and X11 boards): name, status, and the event log, power,
// identify light and clock of the server by Redfish, and the pages and firmware update of their web, as the
// Maintenance > Firmware Update page does.
package supermicro

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/bmc"
	"github.com/inode64/netbrida/internal/device/passwd"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/secret"
	"github.com/inode64/netbrida/internal/sleep"
	"github.com/inode64/netbrida/internal/transport/web"
)

const (
	managerPath   = "/redfish/v1/Managers/1"
	interfacePath = "/redfish/v1/Managers/1/EthernetInterfaces/1"
	redfishTime   = 15 * time.Second
	patchTime     = 30 * time.Second
	renamePause   = 10 * time.Second
	renameLimit   = 4 * time.Minute
	staticOrigin  = "Static"
	briefLength   = 200
	authorization = "Authorization"
	// odataID is the field of a Redfish reference that holds the path of what it points to.
	odataID = "@odata.id"
)

var (
	errUnexpected  = errors.New("unexpected answer from the BMC")
	errRefused     = errors.New("login refused")
	errUnsupported = errors.New("not offered by this BMC firmware")
	errBadRequest  = errors.New("request refused by the BMC")
	hostName       = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9-]{0,62}$`)
)

// Specs returns the Supermicro BMC functions.
func Specs() []*action.Spec {
	return append([]*action.Spec{
		{
			Run: info, Kind: config.KindBMC, Name: "info", Families: families(), Change: nil, Level: config.LevelRead,
			Params:  nil,
			Summary: "Show by Redfish the firmware version, host name and IPv4 addresses of the BMC.",
		},
		{
			Run: name, Kind: config.KindBMC, Name: "name", Families: families(), Change: nil, Level: config.LevelWrite,
			Summary: "Set the host name of the BMC by Redfish, together with its current static IPv4 address " +
				"(the device address), then wait for it to answer and show the result. Refuses a BMC whose " +
				"address is not static.",
			Params: []action.Param{
				{Name: "name", Description: "Host name.", Type: action.String, Required: true},
				{
					Name: "name_only", Type: action.Boolean, Required: false,
					Description: "Send only the name: an X10 with firmware 3.89 refuses the address in the request.",
				},
			},
		},
		uniform.CheckSpec(config.KindBMC, families(), " Supermicro BMCs: the web (default), by a Redfish request "+
			"with the credentials, which takes none of the few web sessions the BMC allows.", check),
		uniform.InterfacesSpec(config.KindBMC, families(), " Supermicro BMCs list their own management "+
			"interface, not the server's.", interfaces),
		uniform.UptimeSpec(config.KindBMC, families(), " Supermicro BMCs report their uptime only by SNMP: "+
			"it is read with the community of the configuration when their agent answers.", uptime),
		passwd.Spec(config.KindBMC, families(), password),
		uniform.RebootSpec(config.KindBMC, families(), " Only the BMC restarts, by Redfish Manager.Reset; the "+
			"server keeps running.", reboot),
		uniform.SNMPSpec(config.KindBMC, families(), " Supermicro BMCs: by Redfish, through NetworkProtocol or "+
			"their own SNMP resource.", snmp),
		uniform.BackupSpec(config.KindBMC, families(), " Supermicro BMCs: the IPMI configuration file (.bin) "+
			"of Maintenance > IPMI Configuration.", backup),
		uniform.RestoreSpec(config.KindBMC, families(), " Supermicro BMCs: the .bin file goes to Reload of "+
			"Maintenance > IPMI Configuration, at most 1 MiB; the BMC restarts and netbrida waits for it.",
			restore),
		webSpec(),
		firmwareSpec(),
	}, slices.Concat(systemSpecs(), sensorSpecs())...)
}

func families() []string { return []string{bmc.Supermicro} }

// redfish is a Redfish client with HTTP basic authentication.
type redfish struct {
	web           *web.Session
	masker        *secret.Masker
	authorization string
}

func newRedfish(req *action.Request) (*redfish, error) {
	password, err := req.Password()
	if err != nil {
		return nil, err
	}

	return newRedfishAs(req, req.User(), password)
}

// newRedfishAs is a Redfish client with the given credentials, such as a password being checked.
func newRedfishAs(req *action.Request, user, password string) (*redfish, error) {
	session, err := web.NewWithTLS(req.Address(), req.Device.TLS.CAFile, req.Device.TLS.SkipVerify)
	if err != nil {
		return nil, err
	}

	session.UseHTTPS()

	credentials := base64.StdEncoding.EncodeToString([]byte(user + ":" + password))

	return &redfish{web: session, masker: req.Masker, authorization: "Basic " + credentials}, nil
}

func (r *redfish) fetch(ctx context.Context, path string) (*web.Response, error) {
	response, err := r.web.Get(ctx, path, web.Header(authorization, r.authorization), web.Timeout(redfishTime))
	if err != nil {
		return nil, err
	}

	if response.Status == http.StatusUnauthorized {
		return nil, fmt.Errorf("%w: %s answers HTTP %d", errRefused, path, response.Status)
	}

	if response.Status != http.StatusOK {
		return nil, fmt.Errorf("%w: %s answers HTTP %d", errUnexpected, path, response.Status)
	}

	return response, nil
}

// changing are the options of a request that changes something: the credentials, the time it may take and,
// when etag is set, If-Match, so the BMC refuses a change of what is no longer as it was read.
func (r *redfish) changing(etag string) []web.Option {
	options := []web.Option{web.Header(authorization, r.authorization), web.Timeout(patchTime)}
	if etag != "" {
		options = append(options, web.Header("If-Match", etag))
	}

	return options
}

// etagOf is the version of what an answer shows, which a change of it sends back.
func etagOf(response *web.Response) string { return response.Header.Get("ETag") }

// send PATCHes or POSTs body as JSON, with If-Match when etag is set, and fails unless the BMC accepts it.
func (r *redfish) send(ctx context.Context, method, path string, body any, etag string) error {
	data, err := json.Marshal(body)
	if err != nil {
		return fmt.Errorf("encode request: %w", err)
	}

	response, err := r.web.Do(ctx, method, path, "application/json", data, r.changing(etag)...)
	if err != nil {
		return err
	}

	if !response.Success() {
		cause := errUnexpected
		if response.Status == http.StatusBadRequest {
			cause = errBadRequest
		}

		// Masked before the cut: the BMC may quote the password it refuses, and part of one is no longer hidden.
		return fmt.Errorf("%w: %s %s answered HTTP %d %s", cause, method, path, response.Status,
			brief(r.masker.Mask(response.Text()), briefLength))
	}

	return nil
}

func (r *redfish) get(ctx context.Context, path string, target any) error {
	response, err := r.fetch(ctx, path)
	if err != nil {
		return err
	}

	return decode(response.Body, target)
}

func decode(data []byte, target any) error {
	err := json.Unmarshal(data, target)
	if err != nil {
		return fmt.Errorf("%w: %w", errUnexpected, err)
	}

	return nil
}

// address is one IPv4 address of the BMC interface. Field names follow the Redfish schema, which
// encoding/json matches without tags.
type address struct {
	Address       string
	AddressOrigin string
	Gateway       string
	SubnetMask    string
}

// ethernet is the BMC interface as Redfish describes it.
type ethernet struct {
	HostName      string
	IPv4Addresses []address
}

func (e *ethernet) String() string {
	text := fmt.Appendf(nil, "name %s, IPv4", e.HostName)

	for _, item := range e.IPv4Addresses {
		text = fmt.Appendf(text, " %s (%s, gateway %s)", item.Address, item.AddressOrigin, item.Gateway)
	}

	return string(text)
}

func (r *redfish) ethernet(ctx context.Context) (*ethernet, error) {
	current := new(ethernet)

	err := r.get(ctx, interfacePath, current)
	if err != nil {
		return nil, err
	}

	return current, nil
}

func (r *redfish) firmware(ctx context.Context) (string, error) {
	var manager struct {
		FirmwareVersion string
	}

	err := r.get(ctx, managerPath, &manager)
	if err != nil {
		return "", err
	}

	if manager.FirmwareVersion == "" {
		return "", fmt.Errorf("%w: no FirmwareVersion", errUnexpected)
	}

	return manager.FirmwareVersion, nil
}

func info(ctx context.Context, req *action.Request) error {
	client, err := newRedfish(req)
	if err != nil {
		return err
	}

	version, err := client.firmware(ctx)
	if err != nil {
		return err
	}

	current, err := client.ethernet(ctx)
	if err != nil {
		return err
	}

	req.Printf("%s: firmware %s, %s", req.Name, version, current)

	return nil
}

func check(ctx context.Context, req *action.Request) error {
	via, err := uniform.CheckVia(req, uniform.ViaWeb)
	if err != nil {
		return err
	}

	if via != uniform.ViaWeb {
		return uniform.NoCheck(req, via)
	}

	client, err := newRedfish(req)
	if err != nil {
		return err
	}

	_, err = client.firmware(ctx)
	if err != nil {
		return err
	}

	req.Printf("%s (%s): web login as %s accepted", req.Name, req.Family, req.User())

	return nil
}

func name(ctx context.Context, req *action.Request) error {
	newName := req.Args.String("name")
	if !hostName.MatchString(newName) {
		return fmt.Errorf("%w: %q is not a host name (letters, digits and dashes, up to 63)",
			action.ErrArguments, newName)
	}

	client, err := newRedfish(req)
	if err != nil {
		return err
	}

	err = client.rename(ctx, req, newName, req.Args.Bool("name_only"))
	if err != nil {
		return err
	}

	return client.waitName(ctx, req, newName, renamePause, renameLimit)
}

// waitName reads the name every pause until it is newName: the BMC may stop answering for a while, and one that
// accepts the change without doing it keeps the old one.
func (r *redfish) waitName(
	ctx context.Context, req *action.Request, newName string, pause, limit time.Duration,
) error {
	start := time.Now()

	for {
		err := sleep.For(ctx, pause)
		if err != nil {
			return err
		}

		current, readErr := r.ethernet(ctx)
		if readErr == nil && strings.EqualFold(current.HostName, newName) {
			req.Printf("%s: after: %s (%s later)", req.Name, current, time.Since(start).Round(time.Second))

			return nil
		}

		if time.Since(start) <= limit {
			continue
		}

		if readErr != nil {
			return fmt.Errorf("%s does not answer by Redfish after %s: %w", req.Name, limit, readErr)
		}

		return fmt.Errorf("%w: the BMC took the change but kept the name %s", errUnexpected, current.HostName)
	}
}

// rename patches the interface with the name, sending the ETag when the firmware gives one. The request
// also carries the current static address: on an X11SSH-F with firmware 1.71, a request with only the
// name brought back an old stored address. Newer firmware only takes it in IPv4StaticAddresses.
func (r *redfish) rename(ctx context.Context, req *action.Request, newName string, nameOnly bool) error {
	response, err := r.fetch(ctx, interfacePath)
	if err != nil {
		return err
	}

	var raw map[string]json.RawMessage

	current := new(ethernet)

	err = decode(response.Body, &raw)
	if err == nil {
		err = decode(response.Body, current)
	}

	if err != nil {
		return err
	}

	body, err := renameBody(raw, current, req.Host(), newName, nameOnly)
	if err != nil {
		return err
	}

	req.Printf("%s: before: %s", req.Name, current)

	etag := etagOf(response)

	response, err = r.web.Do(ctx, http.MethodPatch, interfacePath, "application/json", body, r.changing(etag)...)
	if err != nil {
		return err
	}

	withETag := ""
	if etag != "" {
		withETag = " (with ETag)"
	}

	req.Printf("%s: PATCH HTTP %d%s %s", req.Name, response.Status, withETag, brief(response.Text(), briefLength))

	if !response.Success() {
		return fmt.Errorf("%w: the name was not accepted (HTTP %d)", errUnexpected, response.Status)
	}

	return nil
}

// renameBody builds the request, refusing a BMC that is not on exactly one static address equal to the
// device address: sending another address would move it.
func renameBody(
	raw map[string]json.RawMessage, current *ethernet, deviceAddress, newName string, nameOnly bool,
) ([]byte, error) {
	var matches []address

	for _, item := range current.IPv4Addresses {
		if item.Address == deviceAddress {
			matches = append(matches, item)
		}
	}

	if len(matches) != 1 || matches[0].AddressOrigin != staticOrigin {
		return nil, fmt.Errorf("%w: the BMC is not on the static address %s; nothing changed",
			errUnexpected, deviceAddress)
	}

	body := map[string]any{"HostName": newName}

	if !nameOnly {
		key := "IPv4Addresses"
		if _, found := raw["IPv4StaticAddresses"]; found {
			key = "IPv4StaticAddresses"
		}

		body[key] = []map[string]string{{
			"Address": matches[0].Address, "SubnetMask": matches[0].SubnetMask, "Gateway": matches[0].Gateway,
		}}
	}

	data, err := json.Marshal(body)
	if err != nil {
		return nil, fmt.Errorf("encode request: %w", err)
	}

	return data, nil
}

func brief(text string, limit int) string {
	text = newlines.ReplaceAllString(text, "")
	if len(text) > limit {
		return text[:limit]
	}

	return text
}

var newlines = regexp.MustCompile(`[\r\n]+`)
