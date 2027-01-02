package network

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/filelock"
	"github.com/inode64/netbrida/internal/transport/snmpclient"
	"github.com/inode64/netbrida/internal/transport/sshclient"
	"github.com/inode64/netbrida/internal/transport/web"
)

// The checks of management-audit, as the checks parameter names them.
const (
	checkSNMP     = "snmp"
	checkSSH      = "ssh"
	checkHTTPS    = "https"
	checkServices = "services"
	paramChecks   = "checks"
)

// Kinds of findings of management-audit.
const (
	kindFactory     = "factory-community"
	kindSSHKey      = "ssh-host-key"
	kindCertificate = "https-certificate"
	// openSuffix follows a service in the kind of the finding of one that is open.
	openSuffix     = "-open"
	kindTelnetOpen = config.ServiceTelnet + openSuffix
	kindHTTPOpen   = config.ServiceHTTP + openSuffix
)

// The ports management-audit asks: those of a device whose address names no web port.
const (
	portTelnet = "23"
	portHTTP   = "80"
	portHTTPS  = "443"
)

// communityPrivate is the factory community that often writes too.
const (
	communityPublic  = "public"
	communityPrivate = "private"
)

// factoryCommunities are the communities devices come with.
func factoryCommunities() []string { return []string{communityPublic, communityPrivate} }

func managementChecks() []string { return []string{checkSNMP, checkSSH, checkHTTPS, checkServices} }

func (f *functions) managementAuditSpec() *action.Spec {
	return spec("management-audit", "Check, read only, how the configured devices are managed, and report as "+
		"alerts an SNMP agent that answers a factory community, public or private, with a GET of sysObjectID "+
		"(factory-community); telnet (tcp/23) or HTTP (tcp/80, unless it only redirects to HTTPS) open on a "+
		"device global.closed_services tells to keep them closed, but the services its open_services lists "+
		"(telnet-open, http-open); and an SSH host key (tcp/22) or HTTPS certificate (the port of the address "+
		"or tcp/443) other than the one recorded for the device in the state directory, which stays reported "+
		"for recent (ssh-host-key, https-certificate). The SSH connection ends within the key exchange, "+
		"before any login, and the certificate is read without trusting it. Telnet is only probed where it "+
		"must be closed: TP-Link switches count bare telnet connections as failed logins. Devices count each "+
		"factory community they refuse as a failed SNMP request, and may send an authenticationFailure trap.",
		f.managementAudit,
		slices.Concat(deviceSelection(), []action.Param{
			param(paramChecks, action.Lines, false, "Checks to run, one per line: snmp, ssh, https and services "+
				"(default every one)."),
			param(paramRecent, action.String, false, "How long a changed SSH host key or HTTPS certificate stays "+
				"reported (default 1h, 1m to 168h)."),
			fleetParallel().param("Devices checked"),
		}, reportParams())...,
	)
}

// managedDevice is what management-audit found on one device.
type managedDevice struct {
	Expires time.Time `json:"https_expires,omitzero"`
	Name    string    `json:"name"`
	Address string    `json:"address"`
	// SSHKey is the fingerprint of the host key and SSHType its algorithm; Certificate is the fingerprint of
	// the certificate.
	SSHKey      string `json:"ssh_host_key,omitempty"`
	SSHType     string `json:"ssh_key_type,omitempty"`
	Certificate string `json:"https_certificate,omitempty"`
	Subject     string `json:"https_subject,omitempty"`
	Issuer      string `json:"https_issuer,omitempty"`
	// Factory are the factory communities the agent answered, Open the services that must be closed and
	// take connections.
	Factory []string `json:"factory_communities"`
	Open    []string `json:"open_services"`
	notes   []string
	// Answered tells whether the device answered anything: what one that did not would tell is missing.
	Answered bool `json:"answered"`
}

// managementReport is the JSON object of management-audit.
type managementReport struct {
	managedDevices
	lanReport
}

// managedDevices are the devices management-audit checked.
type managedDevices struct {
	Devices []managedDevice `json:"devices"`
}

// managementRun is what every device of a run is checked with.
type managementRun struct {
	options *snmpclient.Options
	checks  []string
}

func (f *functions) managementAudit(ctx context.Context, req *action.Request) error {
	run, recent, workers, err := managementSettings(req)
	if err != nil {
		return err
	}

	members, err := fleetMembers(req)
	if err != nil {
		return err
	}

	notes := &noter{req: req, notes: []string{}}
	run.notes(req, members, notes)

	devices := make([]managedDevice, len(members))
	step := max(len(members)/statusSteps, 1)

	var finished atomic.Int64

	forEach(ctx, len(members), workers, func(index int) {
		devices[index] = f.manage(ctx, req, members[index], run)

		if done := finished.Add(1); done%int64(step) == 0 {
			req.Statusf("management-audit: %d of %d devices", done, len(members))
		}
	})

	if ctx.Err() != nil {
		return fmt.Errorf("management-audit: %w", ctx.Err())
	}

	found, unanswered := managementFindings(devices, notes)

	var first []string

	now := f.now()

	err = filelock.Update(req.State(), managementFile, loadManagement, func(state *managementState) {
		first = state.record(devices, now)
		found = append(found, state.recentChanges(devices, now, recent)...)
	})
	if err != nil {
		return err
	}

	if len(first) > 0 {
		notes.notef("first SSH host key or HTTPS certificate recorded of %s: a change from now on is an alert",
			listed(first))
	}

	report := &managementReport{Devices: devices, lanReport: f.settle("management-audit", found, unanswered)}

	return report.finish(ctx, req, report, notes, func() error { return printManaged(req, devices) },
		managementFile)
}

// managementSettings reads the parameters of a run: what to check with, for how long a change stays reported
// and how many devices to check at once.
func managementSettings(req *action.Request) (*managementRun, time.Duration, int, error) {
	checks := req.Args.Lines(paramChecks)
	for _, check := range checks {
		if !slices.Contains(managementChecks(), check) {
			return nil, 0, 0, fmt.Errorf("%w: check %q is not one of %s", action.ErrArguments, check,
				strings.Join(managementChecks(), ", "))
		}
	}

	recent, err := recentWindow(req)
	if err != nil {
		return nil, 0, 0, err
	}

	workers, err := fleetParallel().workers(req)
	if err != nil {
		return nil, 0, 0, err
	}

	if len(checks) == 0 {
		checks = managementChecks()
	}

	run := &managementRun{
		options: &snmpclient.Options{Community: "", Timeout: fleetTimeout, Retries: 1, Port: 0},
		checks:  checks,
	}

	return run, recent, workers, nil
}

func (r *managementRun) has(check string) bool { return slices.Contains(r.checks, check) }

// notes tells what the run leaves unchecked whatever the devices answer.
func (r *managementRun) notes(req *action.Request, members []member, notes *noter) {
	if r.has(checkSNMP) {
		if community := configuredCommunity(req, nil); slices.Contains(factoryCommunities(), community) {
			notes.notef("global.snmp.community is the factory community %s: it is not reported", community)
		}

		for _, item := range members {
			community := configuredCommunity(req, item.device)
			if item.device.OwnCommunity() && slices.Contains(factoryCommunities(), community) {
				notes.notef("%s: its snmp.community is the factory community %s: it is not reported", item.name,
					community)
			}
		}
	}

	if r.has(checkServices) && len(req.Config.Global.ClosedServices) == 0 {
		notes.notef("global.closed_services lists no service: telnet and HTTP are not checked")
	}
}

// configuredCommunity is the community netbrida reads device with, which is not asked as a factory one; that of the
// network without a device. It is empty when there is none: the factory ones are still asked.
func configuredCommunity(req *action.Request, device *config.Device) string {
	community, err := req.SNMPCommunityOf(device)
	if err != nil {
		return ""
	}

	return community
}

// manage checks one device.
func (f *functions) manage(ctx context.Context, req *action.Request, item member, run *managementRun) managedDevice {
	host, webPort := item.device.HostPort("")
	community := configuredCommunity(req, item.device)
	result := managedDevice{
		Expires: time.Time{}, Name: item.name, Address: host, SSHKey: "", SSHType: "", Certificate: "", Subject: "",
		Issuer: "", Factory: []string{}, Open: []string{}, notes: nil, Answered: false,
	}

	if run.has(checkSNMP) {
		result.Factory = f.factory(ctx, host, community, run)
	}

	if run.has(checkSSH) {
		f.readSSHKey(ctx, item, &result)
	}

	if run.has(checkHTTPS) {
		certificate, err := f.certificate(ctx, host, cmp.Or(webPort, portHTTPS))
		if err == nil {
			result.Certificate, result.Subject, result.Issuer = certificate.Fingerprint, certificate.Subject,
				certificate.Issuer
			result.Expires = certificate.NotAfter
		}
	}

	if run.has(checkServices) {
		result.Open = f.openServices(ctx, host, req.Config.Global.ClosedOn(item.device))
	}

	result.Answered = len(result.Factory) > 0 || result.SSHKey != "" || result.Certificate != "" ||
		len(result.Open) > 0 || len(result.notes) > 0 || f.reached(ctx, host, webPort, community, run)

	return result
}

// factory asks the agent of host for sysObjectID with each factory community but configured, and returns those it
// answered.
func (f *functions) factory(ctx context.Context, host, configured string, run *managementRun) []string {
	answered := []string{}

	for _, community := range factoryCommunities() {
		if community == configured {
			continue
		}

		options := *run.options
		options.Community = community

		// An agent that takes the community answers, even without the object.
		_, err := f.connect(host, &options).Get(ctx, sysObjectID)
		if (err == nil || errors.Is(err, snmpclient.ErrAgent)) && !errors.Is(err, snmpclient.ErrUnauthorized) {
			answered = append(answered, community)
		}
	}

	return answered
}

// readSSHKey reads the SSH host key of a device with the algorithms of its configuration. A device that takes
// the connection and gives no key is noted.
func (f *functions) readSSHKey(ctx context.Context, item member, result *managedDevice) {
	options := &sshclient.Options{
		User: "", Password: "", KnownHosts: "", HostKeyAlgorithms: item.device.SSH.HostKeyAlgorithms,
		KeyExchanges: item.device.SSH.KeyExchanges, Ciphers: item.device.SSH.Ciphers,
	}

	key, err := f.hostKey(ctx, result.Address, options)

	switch {
	case err == nil:
		result.SSHKey, result.SSHType = key.Fingerprint, key.Type
	case errors.Is(err, sshclient.ErrNoHostKey):
		result.notes = append(result.notes, fmt.Sprintf("%s: SSH gave no host key, so it is not checked: %v",
			item.name, err))
	}
}

// openServices returns the services of closed that take connections on host. A port 80 that only sends the
// browser to HTTPS is closed: no login crosses it.
func (f *functions) openServices(ctx context.Context, host string, closed []string) []string {
	open := []string{}

	for _, service := range closed {
		switch service {
		case config.ServiceTelnet:
			if f.probe(ctx, host, portTelnet) {
				open = append(open, service)
			}
		case config.ServiceHTTP:
			if f.probe(ctx, host, portHTTP) && !f.redirects(ctx, host, portHTTP) {
				open = append(open, service)
			}
		}
	}

	return open
}

// reached tells whether a device that answered none of the checks answers SNMP with community, the configured one,
// or takes connections on its web port.
func (f *functions) reached(ctx context.Context, host, webPort, community string, run *managementRun) bool {
	if community != "" {
		options := *run.options
		options.Community = community

		_, err := f.connect(host, &options).Get(ctx, sysObjectID)
		if err == nil || errors.Is(err, snmpclient.ErrAgent) {
			return true
		}
	}

	return f.webPort(ctx, host, webPort) != ""
}

// redirectsToHTTPS tells whether the web of host on port answers only by sending the browser to HTTPS.
func redirectsToHTTPS(ctx context.Context, host, port string) bool {
	response, err := web.New(net.JoinHostPort(host, port)).Get(ctx, "/", web.Timeout(fleetTimeout))

	if err != nil || response == nil {
		return false
	}

	return response.Status >= http.StatusMultipleChoices && response.Status < http.StatusBadRequest &&
		strings.HasPrefix(strings.ToLower(response.Location), "https://")
}

// managementFindings are the factory communities and the open services the devices showed, with their notes,
// and the devices that answered nothing.
func managementFindings(devices []managedDevice, notes *noter) ([]finding, []string) {
	found := []finding{}

	var unanswered []string

	for index := range devices {
		item := &devices[index]

		for _, note := range item.notes {
			notes.notef("%s", note)
		}

		if !item.Answered {
			unanswered = append(unanswered, item.Name)
		}

		base := finding{
			At: time.Time{}, Severity: severityAlert, Kind: "", IP: item.Address, MAC: "", Previous: "",
			Interface: "", Where: item.Name, Detail: "",
		}

		if len(item.Factory) > 0 {
			base.Kind, base.Detail = kindFactory, factoryDetail(item.Factory)
			found = append(found, base)
		}

		for _, service := range item.Open {
			base.Kind, base.Detail = service+openSuffix, serviceDetail(service)
			found = append(found, base)
		}
	}

	if len(unanswered) > 0 {
		notes.notef("no answer from %s by SNMP or TCP: what they would tell is missing", listed(unanswered))
	}

	return found, unanswered
}

func factoryDetail(communities []string) string {
	detail := "answers SNMP with the factory community " + communities[0]
	if len(communities) > 1 {
		detail = "answers SNMP with the factory communities " + listed(communities)
	}

	if slices.Contains(communities, communityPrivate) {
		return detail + ": anyone on the network reads it, and private often changes its configuration too"
	}

	return detail + ": anyone on the network reads it"
}

func serviceDetail(service string) string {
	if service == config.ServiceTelnet {
		return "telnet takes connections on tcp/" + portTelnet + ", which global.closed_services closes: its " +
			"logins cross the network in clear"
	}

	return "HTTP serves tcp/" + portHTTP + " rather than sending to HTTPS, which global.closed_services " +
		"closes: its logins cross the network in clear"
}

// printManaged writes what each device presented.
func printManaged(req *action.Request, devices []managedDevice) error {
	rows := make([][]string, 0, 1+len(devices))
	rows = append(rows, []string{
		"DEVICE", "ADDRESS", "SSH HOST KEY", "HTTPS CERTIFICATE", "EXPIRES", "FACTORY SNMP",
		"OPEN",
	})

	for _, item := range devices {
		expires := noValue
		if !item.Expires.IsZero() {
			expires = item.Expires.Format(time.DateOnly)
		}

		rows = append(rows, []string{
			item.Name, item.Address, cmp.Or(strings.TrimSpace(item.SSHType+" "+item.SSHKey), noValue),
			cmp.Or(item.Certificate, noValue), expires,
			cmp.Or(strings.Join(item.Factory, ", "), noValue), cmp.Or(strings.Join(item.Open, ", "), noValue),
		})
	}

	return uniform.PrintTable(req, rows)
}
