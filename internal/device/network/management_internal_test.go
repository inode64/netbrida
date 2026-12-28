package network

import (
	"net"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/inode64/netbrida/internal/transport/snmpclient"
	"github.com/inode64/netbrida/internal/transport/sshclient"
	"github.com/inode64/netbrida/internal/transport/web"
)

// sw-a is a switch with telnet and HTTP to keep closed, ups a UPS card whose only web is HTTP and lost a
// device that answers nothing.
const (
	managementConfig = "global:\n  user: a\n  snmp:\n    community: " + testCommunity + "\n" +
		"  closed_services: [telnet, http]\n" +
		"devices:\n  sw-a: {address: 192.0.2.10, type: switch}\n" +
		"  ups: {address: 192.0.2.20, type: ups, open_services: [http]}\n" +
		"  lost: {address: 192.0.2.40, type: switch}\n"
	managedSwitch = "192.0.2.10"
	managedUPS    = "192.0.2.20"
)

func managedAudit(t *testing.T) *audit {
	t.Helper()

	audit := newAudit(t, managementConfig)
	fakes := &audit.managed
	fakes.factory[managedSwitch] = []string{"public"}
	fakes.keys[managedSwitch] = sshclient.HostKey{Type: "ssh-rsa", Fingerprint: "SHA256:first"}
	fakes.certs[managedSwitch] = web.Certificate{
		NotAfter: time.Date(2026, 12, 31, 0, 0, 0, 0, time.UTC), Fingerprint: "SHA256:cert", Subject: "CN=sw-a",
		Issuer: "CN=sw-a",
	}
	// Telnet is open on sw-a, whose HTTP only redirects to HTTPS; HTTP is open on ups, which may keep it.
	fakes.ports[managedSwitch+":23"], fakes.ports[managedSwitch+":80"] = true, true
	fakes.redirects[managedSwitch] = true
	fakes.ports[managedUPS+":80"] = true

	return audit
}

func (a *audit) managementReport(args map[string]any) managementReport {
	a.t.Helper()

	var report managementReport

	a.read("management-audit", args, &report)

	return report
}

func problems(report *managementReport) []string {
	names := make([]string, 0, len(report.Findings))
	for _, item := range report.Findings {
		names = append(names, item.Problem)
	}

	return names
}

func TestManagementAuditFindsFactoryCommunitiesAndOpenServices(t *testing.T) {
	t.Parallel()

	audit := managedAudit(t)
	report := audit.managementReport(map[string]any{})

	if !slices.Equal(problems(&report), []string{"factory-community|sw-a", "telnet-open|sw-a"}) ||
		report.Findings[0].Detail != "answers SNMP with the factory community public: anyone on the network "+
			"reads it" || report.Findings[0].IP != managedSwitch ||
		!slices.Equal(report.Unanswered, []string{"lost"}) || report.Alerts != 2 ||
		!slices.Contains(report.Notes, "first SSH host key or HTTPS certificate recorded of sw-a: a change from "+
			"now on is an alert") ||
		!slices.Contains(report.Notes, "no answer from lost by SNMP or TCP: what they would tell is missing") {
		t.Fatalf("first run = %+v", report)
	}

	// A web that serves HTTP rather than redirecting is open; private often writes too.
	audit.managed.redirects[managedSwitch] = false
	audit.managed.factory[managedSwitch] = []string{"public", "private"}

	report = audit.managementReport(map[string]any{paramDevices: []string{"sw-a"}})
	if !slices.Equal(problems(&report), []string{"factory-community|sw-a", "http-open|sw-a", "telnet-open|sw-a"}) ||
		!strings.HasSuffix(report.Findings[0].Detail, "and private often changes its configuration too") ||
		len(report.Unanswered) != 0 {
		t.Fatalf("HTTP served = %+v", report)
	}

	// Only the checks asked run.
	report = audit.managementReport(map[string]any{paramChecks: []string{checkSSH, checkHTTPS}})
	if len(report.Findings) != 0 {
		t.Fatalf("ssh and https only = %+v", report)
	}

	_, err := audit.function("management-audit", map[string]any{paramChecks: []string{"ftp"}})
	if err == nil {
		t.Fatal("management-audit took check ftp")
	}
}

func TestManagementAuditReportsAChangedHostKeyForRecent(t *testing.T) {
	t.Parallel()

	audit := managedAudit(t)
	args := map[string]any{paramChecks: []string{checkSSH, checkHTTPS}}
	audit.managementReport(args)

	// Ten minutes later sw-a presents another key and another certificate.
	audit.clock = audit.clock.Add(10 * time.Minute)
	audit.managed.keys[managedSwitch] = sshclient.HostKey{Type: "ssh-ed25519", Fingerprint: "SHA256:second"}
	certificate := audit.managed.certs[managedSwitch]
	certificate.Fingerprint, certificate.Issuer = "SHA256:other", "CN=intruder"
	audit.managed.certs[managedSwitch] = certificate

	report := audit.managementReport(args)
	if !slices.Equal(problems(&report), []string{"https-certificate|sw-a", "ssh-host-key|sw-a"}) ||
		report.Findings[1].Previous != "SHA256:first" ||
		report.Findings[1].Detail != "the SSH host key recorded since 2026-01-05 (ssh-rsa) is now SHA256:second "+
			"(ssh-ed25519): a reset or replaced device, new firmware or certificate, or a host in the middle" ||
		!strings.HasPrefix(report.Findings[0].Detail, "the HTTPS certificate recorded since 2026-01-05 (CN=sw-a, "+
			"until 2026-12-31) is now SHA256:other (CN=sw-a, issued by CN=intruder, until 2026-12-31)") {
		t.Fatalf("changed = %+v", report)
	}

	// The change stays reported for recent, and the new key is the one recorded.
	audit.clock = audit.clock.Add(30 * time.Minute)
	if report = audit.managementReport(args); len(report.Findings) != 2 {
		t.Fatalf("within recent = %+v", report)
	}

	audit.clock = audit.clock.Add(time.Hour)
	if report = audit.managementReport(args); len(report.Findings) != 0 {
		t.Fatalf("after recent = %+v", report)
	}
}

// An HTTP that only sends the browser to HTTPS is no plain-text web. A redirect elsewhere, a page or an error
// are, and a web that does not answer redirects nowhere.
func TestRedirectsToHTTPSOnlyForARedirectToHTTPS(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		name, location string
		status         int
		want           bool
	}{
		{name: "moved to HTTPS", status: http.StatusMovedPermanently, location: "https://192.0.2.10/", want: true},
		{name: "found in capitals", status: http.StatusFound, location: "HTTPS://sw-a/login", want: true},
		{name: "to plain HTTP", status: http.StatusFound, location: "http://192.0.2.10/login", want: false},
		{name: "a page", status: http.StatusOK, location: "", want: false},
		{name: "an error", status: http.StatusBadRequest, location: "https://192.0.2.10/", want: false},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
				if test.location != "" {
					writer.Header().Set("Location", test.location)
				}

				writer.WriteHeader(test.status)
			}))
			t.Cleanup(server.Close)

			host, port, err := net.SplitHostPort(server.Listener.Addr().String())
			if err != nil {
				t.Fatal(err)
			}

			if got := redirectsToHTTPS(t.Context(), host, port); got != test.want {
				t.Fatalf("redirectsToHTTPS with HTTP %d to %q = %v; want %v", test.status, test.location, got,
					test.want)
			}
		})
	}

	server := httptest.NewServer(http.NotFoundHandler())
	host, port, err := net.SplitHostPort(server.Listener.Addr().String())
	server.Close()

	if err != nil {
		t.Fatal(err)
	}

	if redirectsToHTTPS(t.Context(), host, port) {
		t.Fatal("redirectsToHTTPS of a closed port = true")
	}
}

// An agent that answers with an error took the community, unless the error is that it did not.
func TestManagementAuditTakesAnErrorOfTheAgentAsAnAnswer(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		refusal  error
		findings []string
	}{
		"no such object": {refusal: snmpclient.ErrAgent, findings: []string{"factory-community|lost"}},
		"not authorized": {refusal: snmpclient.ErrUnauthorized, findings: []string{}},
	} {
		audit := managedAudit(t)
		audit.managed.refusal["192.0.2.40"] = test.refusal

		report := audit.managementReport(map[string]any{paramDevices: []string{"lost"}})
		if !slices.Equal(problems(&report), test.findings) || len(report.Unanswered) != 0 {
			t.Errorf("%s = %+v", name, report)
		}
	}
}
