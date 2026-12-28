package supermicro

import (
	"bytes"
	"context"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/bmc"
	"github.com/inode64/netbrida/internal/device/reach"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/secret"
)

// Session values of the fake BMC, not credentials.
const (
	testSID         = "SIDa1b2c3d4e5"
	testCSRF        = "TOKf6e5d4c3b2a1"
	menuPage        = "topmenu"
	redirectPath    = "/cgi/url_redirect.cgi"
	ipmiPath        = "/cgi/ipmi.cgi"
	testPassword    = "Secret123"
	phase           = "phase"
	oemSNMPPath     = "/redfish/v1/Managers/1/SNMP"
	resetPath       = "/redfish/v1/Managers/1/Actions/Manager.Reset"
	systemResetPath = "/redfish/v1/Systems/1/Actions/ComputerSystem.Reset"
	selPath         = "/redfish/v1/Systems/1/LogServices/Log1"
	bmcTime         = "2026-12-05T10:22:33+01:00"
	configData      = "\x00SMCCFG\x01"
)

// fakeBMC answers like the web and Redfish of a Supermicro X11 BMC.
type fakeBMC struct {
	address     string
	password    string
	savePage    string
	resetTypes  string
	powerState  string
	systemTypes string
	led         string
	dateTime    string
	bootTarget  string
	bootEnabled string
	// intrusion is the chassis intrusion sensor, none when empty; stillOpen keeps it asserted after a reset,
	// and a re-arm shows only after lagReads more reads, as a real BMC applies it seconds later.
	intrusion    string
	rearmed      string
	systemResets []string
	ipmi         []string
	patches      []string
	ifMatch      []string
	uploaded     []string
	changes      []string
	reloaded     []string
	logouts      int
	lagReads     int
	staticKey    bool
	snmp         bool
	oemSNMP      bool
	ignoreSNMP   bool
	// keepsTarget keeps the target of a boot override that is off, as Redfish lets a BMC do.
	keepsTarget    bool
	noProtocolSNMP bool
	prepared       bool
	plainReset     bool
	stillOpen      bool
	mu             sync.Mutex
}

func (f *fakeBMC) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if strings.HasPrefix(request.URL.Path, "/redfish/") {
		f.redfish(writer, request)

		return
	}

	if request.URL.Path == "/cgi/login.cgi" {
		if request.FormValue("name") == "admin" && request.FormValue("pwd") == f.password {
			// As every firmware seen: an empty SID with an expiry Go cannot read and no path, then the real one.
			writer.Header().Add("Set-Cookie", "SID=; expires=Thursday,01-Jan-1970 00:00:00 GMT; ;Secure; HttpOnly")
			writer.Header().Add("Set-Cookie", "SID="+testSID+"; path=/ ; ;Secure; HttpOnly")
		}

		return
	}

	// The BMC treats a request with any other SID cookie, an empty one included, as a timed-out session.
	var sids []string

	for _, cookie := range request.Cookies() {
		if cookie.Name == "SID" {
			sids = append(sids, cookie.Value)
		}
	}

	if len(sids) != 1 || sids[0] != testSID {
		writer.WriteHeader(http.StatusForbidden)

		return
	}

	f.cgi(writer, request)
}

func (f *fakeBMC) cgi(writer http.ResponseWriter, request *http.Request) {
	page := request.URL.Query().Get("url_name")
	if request.URL.Path == redirectPath && page == menuPage {
		write(writer, `<script>SmcCsrfInsert ("CSRF_TOKEN", "`+testCSRF+`");</script><a href="/cgi/fw.cgi">`)

		return
	}

	if request.URL.Path == "/cgi/logout.cgi" {
		f.logouts++

		return
	}

	// Go sends CSRF_TOKEN as Csrf_token; header names are case-insensitive and CGI sees HTTP_CSRF_TOKEN.
	if request.Header.Get("Csrf_token") != testCSRF {
		writer.WriteHeader(http.StatusForbidden)

		return
	}

	switch request.URL.Path {
	case redirectPath:
		f.page(writer, request, page)
	case "/cgi/op.cgi", "/cgi/save_IPMI_config.cgi":
		body, _ := io.ReadAll(request.Body) //nolint:errcheck // Test server.
		f.changes = append(f.changes, "POST "+request.URL.Path+" "+string(body))
		f.prepared = true
	case configReload:
		f.reload(writer, request)
	case ipmiPath:
		body, _ := io.ReadAll(request.Body) //nolint:errcheck // Test server.
		f.ipmi = append(f.ipmi, string(body))

		write(writer, `<?xml version="1.0"?><IPMI><LOCK_FW_UPLOAD RES="0"/></IPMI>`)
	case "/cgi/oem_firmware_upload.cgi":
		file, header, err := request.FormFile("fw_image")
		if err != nil || request.FormValue(csrfField) != testCSRF {
			writer.WriteHeader(http.StatusForbidden)

			return
		}

		data, _ := io.ReadAll(file) //nolint:errcheck // Test server.
		f.uploaded = append(f.uploaded, header.Filename+":"+string(data))

		write(writer, "<html>ok</html>")
	case "/cgi/upgrade_process.cgi":
		write(writer, "<percent>42</percent>")
	default:
		writer.WriteHeader(http.StatusNotFound)
	}
}

// page serves the pages; the configuration file is opened by a link on most firmware and by a form on 3.7x.
func (f *fakeBMC) page(writer http.ResponseWriter, request *http.Request, page string) {
	kind := request.URL.Query().Get("url_type")

	if request.Method == http.MethodPost {
		body, _ := io.ReadAll(request.Body)       //nolint:errcheck // Test server.
		values, _ := url.ParseQuery(string(body)) //nolint:errcheck // Test server.
		page, kind = values.Get("url_name"), values.Get("url_type")
	}

	switch page {
	case "main_saveconf":
		write(writer, f.savePage)
	case "save_config.bin":
		f.changes = append(f.changes, request.Method+" "+page)

		if !f.prepared || kind != "file" {
			write(writer, "<html>SessionTimeout</html>")

			return
		}

		write(writer, configData)
	default:
		write(writer, "<form action=\"url_redirect.cgi?url_name="+page+"\">"+testCSRF+
			"\n<script src=\"js/fw.js\"></script></form>\n")
	}
}

// reload takes a configuration file and answers through the RELOAD cookie, 0 for a damaged file.
func (f *fakeBMC) reload(writer http.ResponseWriter, request *http.Request) {
	file, header, err := request.FormFile(configField)
	if err != nil {
		writer.WriteHeader(http.StatusBadRequest)

		return
	}

	data, _ := io.ReadAll(file) //nolint:errcheck // Test server.
	f.reloaded = append(f.reloaded, header.Filename+":"+string(data)+":"+request.FormValue(csrfField))

	outcome := "1"
	if string(data) == "damaged" {
		outcome = "0"
	}

	writer.Header().Add("Set-Cookie", "RELOAD="+outcome+"; path=/")
	writer.Header().Set("Location", configPage)
	writer.WriteHeader(http.StatusFound)
}

func (f *fakeBMC) redfish(writer http.ResponseWriter, request *http.Request) {
	user, password, found := request.BasicAuth()
	if !found || user != "admin" || password != f.password {
		writer.WriteHeader(http.StatusUnauthorized)

		return
	}

	if request.Method != http.MethodGet && request.URL.Path != interfacePath {
		f.change(writer, request)

		return
	}

	// With the query, so the second page of the event log is one more page.
	page := fixedPage(request.URL.RequestURI())
	if page != "" {
		write(writer, page)

		return
	}

	switch request.URL.Path {
	case managerPath:
		f.manager(writer)
	case accountsPath + "/2":
		writer.Header().Set("ETag", `"acct2"`)
		write(writer, `{"UserName": "admin"}`)
	case protocolPath:
		snmp := ""
		if !f.noProtocolSNMP {
			snmp = fmt.Sprintf(`, "SNMP": {"ProtocolEnabled": %t, "Port": 161}`, f.snmp)
		}

		writer.Header().Set("ETag", `"np1"`)
		write(writer, `{"HTTP": {"ProtocolEnabled": true, "Port": 80}`+snmp+`}`)
	case oemSNMPPath:
		writer.Header().Set("ETag", `"snmp1"`)
		write(writer, fmt.Sprintf(`{"SnmpEnabled": %t}`, f.snmp))
	case interfacePath:
		f.ethernet(writer, request)
	case systemPath, chassisPath:
		f.server(writer, request.URL.Path)
	default:
		writer.WriteHeader(http.StatusNotFound)
	}
}

// server answers the system or the chassis.
func (f *fakeBMC) server(writer http.ResponseWriter, path string) {
	if path == systemPath {
		f.system(writer)

		return
	}

	// The chassis, with its intrusion sensor when it has one, as an X11 does.
	if f.rearmed != "" && f.lagReads == 0 {
		f.intrusion, f.rearmed = f.rearmed, ""
	}

	f.lagReads = max(f.lagReads-1, 0)

	security := ""
	if f.intrusion != "" {
		security = `, "PhysicalSecurity": {"IntrusionSensorNumber": 170, "IntrusionSensor": "` + f.intrusion +
			`", "IntrusionSensorReArm": "Manual"}`
	}

	writer.Header().Set("ETag", `"ch1"`)
	write(writer, `{"Id": "1", "ChassisType": "RackMount", "Status": {"State": "Enabled", "Health": "OK"}`+
		security+`}`)
}

// system describes the server: power, ComputerSystem.Reset with its types when set, and the identify light.
func (f *fakeBMC) system(writer http.ResponseWriter) {
	allowed := ""
	if f.systemTypes != "" {
		allowed = `, "ResetType@Redfish.AllowableValues": ` + f.systemTypes
	}

	led := ""
	if f.led != "" {
		led = `, "IndicatorLED": "` + f.led + `"`
	}

	boot := ""
	if f.bootTarget != "" {
		boot = `, "Boot": {"BootSourceOverrideEnabled": "` + f.bootEnabled + `", "BootSourceOverrideTarget": "` +
			f.bootTarget + `", "BootSourceOverrideMode": "UEFI", "BootSourceOverrideTarget@Redfish.AllowableValues": ` +
			`["None", "Pxe", "Hdd", "CD/DVD", "BiosSetup", "UsbKey", "UefiHdd"]}`
	}

	writer.Header().Set("ETag", `"sys1"`)
	write(writer, `{"Manufacturer": "Supermicro", "Model": "SYS-TEST", "PowerState": "`+f.powerState+`"`+led+boot+
		`, "Actions": {"#ComputerSystem.Reset": {"target": "`+systemResetPath+`"`+allowed+`}}}`)
}

// fixedPage is a Redfish resource of the fake BMC that never changes, empty for the others.
func fixedPage(path string) string {
	switch path {
	case interfacesPath:
		return `{"Members": [{"@odata.id": "` + interfacePath + `"}]}`
	case logServicesPath:
		return `{"Members": [{"@odata.id": "` + selPath + `"}]}`
	case selPath:
		return `{"Id": "Log1", "LogEntryType": "SEL", "Entries": {"@odata.id": "` + selPath + `/Entries"}}`
	case selPath + "/Entries":
		return `{"Members": [{"Id": "2", "Created": "2026-12-04T08:00:00+01:00", "Severity": "Critical", ` +
			`"Message": "Power Supply Failure", "SensorType": "Power Supply"}, ` +
			`{"@odata.id": "` + selPath + `/Entries/1"}], "Members@odata.nextLink": "` + selPath + `/Entries?skip=2"}`
	case selPath + "/Entries?skip=2":
		return `{"Members": [{"Id": "3", "Created": "2026-12-05T09:00:00+01:00", "Severity": "Warning", ` +
			`"Message": "Fan 2 Lower Critical"}]}`
	case selPath + "/Entries/1":
		return `{"Id": "1", "Created": "2026-12-03T07:00:00+01:00", "Severity": "OK", "Message": "Chassis Intru"}`
	case accountService:
		return `{"MinPasswordLength": 8, "MaxPasswordLength": 20}`
	case accountsPath:
		return `{"Members": [{"@odata.id": "` + accountsPath + `/1"}, {"@odata.id": "` + accountsPath + `/2"}]}`
	case accountsPath + "/1":
		return `{"UserName": "operator"}`
	case thermalPath:
		// As an X10: a fan named by FanName with ReadingRPM, and an absent one.
		return `{"Temperatures": [{"Name": "CPU Temp", "ReadingCelsius": 48, "UpperThresholdNonCritical": 95, ` +
			`"UpperThresholdCritical": 100, "Status": {"State": "Enabled", "Health": "OK"}}, ` +
			`{"Name": "DIMMA1 Temp", "Status": {"State": "Absent"}}], ` +
			`"Fans": [{"FanName": "FAN1", "ReadingRPM": 2000, "LowerThresholdCritical": 500, ` +
			`"Status": {"State": "Enabled", "Health": "OK"}}, {"Name": "FAN2", "Reading": 0, ` +
			`"ReadingUnits": "RPM", "Status": {"State": "Absent"}}]}`
	case powerPath:
		return `{"PowerControl": [{"Name": "System Power Control", "PowerConsumedWatts": 285, ` +
			`"PowerCapacityWatts": 800, "PowerMetrics": {"AverageConsumedWatts": 296, "MaxConsumedWatts": 327}}], ` +
			`"PowerSupplies": [{"Name": "Power Supply Bay 1", "LastPowerOutputWatts": 145, "LineInputVoltage": 230, ` +
			`"Status": {"State": "Enabled", "Health": "OK"}}, {"Name": "Power Supply Bay 2", ` +
			`"Status": {"State": "Enabled", "Health": "Critical"}}], ` +
			`"Redundancy": [{"Name": "PowerSupply Redundancy Group 1", "Mode": "Failover", "MinNumNeeded": 1, ` +
			`"Status": {"State": "Enabled", "Health": "Warning"}}], ` +
			`"Voltages": [{"Name": "12V", "ReadingVolts": 12.32, "Status": {"State": "Enabled", "Health": "OK"}}]}`
	default:
		return ""
	}
}

func (f *fakeBMC) ethernet(writer http.ResponseWriter, request *http.Request) {
	if request.Method == http.MethodPatch {
		body, _ := io.ReadAll(request.Body) //nolint:errcheck // Test server.
		f.patches = append(f.patches, string(body))
		f.ifMatch = append(f.ifMatch, request.Header.Get("If-Match"))

		return
	}

	static := ""
	if f.staticKey {
		static = `, "IPv4StaticAddresses": []`
	}

	writer.Header().Set("ETag", `W/"7"`)
	write(writer, `{"Id": "1", "HostName": "bmc-old", "MACAddress": "00:00:5e:00:53:01", "SpeedMbps": 1000, `+
		`"FullDuplex": true, "InterfaceEnabled": true, "Status": {"State": "Enabled"}, `+
		`"IPv4Addresses": [{"Address": "`+f.address+`", `+
		`"AddressOrigin": "Static", "SubnetMask": "255.255.255.0", "Gateway": "192.0.2.1"}]`+static+`}`)
}

// manager lists Manager.Reset and, under Oem, the factory reset that netbrida must never pick.
func (f *fakeBMC) manager(writer http.ResponseWriter) {
	allowed := ""
	if f.resetTypes != "" {
		allowed = `, "ResetType@Redfish.AllowableValues": ` + f.resetTypes
	}

	oem := ""
	if f.oemSNMP {
		oem = `, "Oem": {"Supermicro": {"SNMP": {"@odata.id": "` + oemSNMPPath + `"}}}`
	}

	write(writer, `{"FirmwareVersion": "01.74.11", "Model": "ASPEED", "DateTime": "`+f.dateTime+`", `+
		`"Actions": {"#Manager.Reset": {"target": "`+
		resetPath+`"`+allowed+`}, "Oem": {"#ManagerConfig.Reset": {"target": "/redfish/v1/Managers/1/Actions/`+
		`Oem/ManagerConfig.Reset"}}}`+oem+`}`)
}

// changeSystem applies a PATCH of the system or the chassis: the indicator LED, the boot override and the
// intrusion sensor, which a chassis still open keeps asserted.
func (f *fakeBMC) changeSystem(fields map[string]any) {
	if led, found := fields["IndicatorLED"].(string); found {
		f.led = led
	}

	security, _ := fields["PhysicalSecurity"].(map[string]any) //nolint:errcheck // See the recorded body.
	if sensor, found := security["IntrusionSensor"].(string); found && !f.stillOpen {
		f.rearmed = sensor
	}

	boot, _ := fields["Boot"].(map[string]any) //nolint:errcheck // Checked through the recorded body.
	if target, found := boot["BootSourceOverrideTarget"].(string); found {
		f.bootEnabled, _ = boot["BootSourceOverrideEnabled"].(string) //nolint:errcheck // See above.

		if f.bootEnabled != bootDisabled || !f.keepsTarget {
			f.bootTarget = target
		}
	}
}

// change records a PATCH or POST as "method path If-Match body" and applies it.
func (f *fakeBMC) change(writer http.ResponseWriter, request *http.Request) {
	body, _ := io.ReadAll(request.Body) //nolint:errcheck // Test server.
	f.changes = append(f.changes, request.Method+" "+request.URL.Path+" "+request.Header.Get("If-Match")+" "+
		string(body))

	var fields map[string]any

	_ = json.Unmarshal(body, &fields) //nolint:errcheck // Checked through the recorded body.

	switch request.URL.Path {
	case accountsPath + "/2":
		f.password, _ = fields["Password"].(string) //nolint:errcheck // Checked through the recorded body.
	case protocolPath:
		snmp, _ := fields["SNMP"].(map[string]any) //nolint:errcheck // Checked through the recorded body.
		enabled, found := snmp["ProtocolEnabled"].(bool)

		if found && !f.ignoreSNMP {
			f.snmp = enabled
		}
	case oemSNMPPath:
		f.snmp, _ = fields["SnmpEnabled"].(bool) //nolint:errcheck // Checked through the recorded body.
	case systemResetPath:
		kind, _ := fields[resetTypeField].(string) //nolint:errcheck // Checked through the recorded resets.
		f.systemResets = append(f.systemResets, kind)

		switch kind {
		case "On", "ForceOn":
			f.powerState = "On"
		case forceOff:
			f.powerState = "Off"
		}

		writer.WriteHeader(http.StatusNoContent)
	case systemPath, chassisPath:
		f.changeSystem(fields)
	case resetPath:
		// Some firmware refuses any ResetType when it lists none.
		if f.plainReset && fields[resetTypeField] != nil {
			writer.WriteHeader(http.StatusBadRequest)

			return
		}

		writer.WriteHeader(http.StatusNoContent)
	default:
		writer.WriteHeader(http.StatusMethodNotAllowed)
	}
}

func write(writer http.ResponseWriter, text string) {
	_, _ = io.WriteString(writer, text) //nolint:errcheck,gosec // Test server with fixed pages.
}

func newFake(t *testing.T) (*fakeBMC, string, string) {
	t.Helper()

	return newFakeBehind(t, func(http.ResponseWriter, *http.Request) bool { return false })
}

// newFakeBehind is newFake with some requests answered by first, which tells whether it did.
func newFakeBehind(
	t *testing.T, first func(http.ResponseWriter, *http.Request) bool,
) (*fakeBMC, string, string) {
	t.Helper()

	fake := new(fakeBMC)
	fake.password = testPassword
	fake.powerState = "On"
	fake.dateTime = bmcTime
	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if !first(writer, request) {
			fake.ServeHTTP(writer, request)
		}
	}))
	t.Cleanup(server.Close)

	address := strings.TrimPrefix(server.URL, "https://")
	// The BMC knows nothing of the port of a forward.
	fake.address, _, _ = strings.Cut(address, ":")

	caFile := filepath.Join(t.TempDir(), "ca.pem")
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Headers: nil, Bytes: server.Certificate().Raw})

	err := os.WriteFile(caFile, data, 0o600)
	if err != nil {
		t.Fatal(err)
	}

	return fake, address, caFile
}

func request(t *testing.T, address, caFile string, args map[string]any) (*action.Request, *bytes.Buffer) {
	t.Helper()

	cfg, err := config.Parse(
		[]byte("global:\n  user: admin\n  password: " + testPassword + "\n  backups: " + t.TempDir() +
			"\ndevices:\n  bmc1:\n    address: " + address + "\n    type: bmc\n    tls:\n      ca_file: " + caFile + "\n"),
	)
	if err != nil {
		t.Fatal(err)
	}

	values := action.NewArgs()
	for name, value := range args {
		values.Set(name, value)
	}

	var out bytes.Buffer

	return action.NewRequest(cfg, "bmc1", cfg.Devices["bmc1"], values, secret.NewMasker(&out)), &out
}

func finish(t *testing.T, req *action.Request, out *bytes.Buffer, err error) string {
	t.Helper()

	if err != nil {
		t.Fatal(err)
	}

	err = req.Masker.Flush()
	if err != nil {
		t.Fatal(err)
	}

	if strings.Contains(out.String(), testSID) || strings.Contains(out.String(), testCSRF) {
		t.Fatalf("output shows the session: %q", out.String())
	}

	return out.String()
}

func TestInfoAndRename(t *testing.T) {
	t.Parallel()

	fake, address, caFile := newFake(t)
	fake.staticKey = true

	req, out := request(t, address, caFile, nil)

	output := finish(t, req, out, info(t.Context(), req))
	if !strings.Contains(output, "firmware 01.74.11, name bmc-old, IPv4 "+fake.address+" (Static") {
		t.Fatalf("info output = %q", output)
	}

	client, err := newRedfish(req)
	if err != nil {
		t.Fatal(err)
	}

	err = client.rename(t.Context(), req, "bmc-new", false)
	if err != nil {
		t.Fatal(err)
	}

	var body map[string]any

	err = json.Unmarshal([]byte(fake.patches[0]), &body)
	if err != nil || body["HostName"] != "bmc-new" || body["IPv4StaticAddresses"] == nil || fake.ifMatch[0] != `W/"7"` {
		t.Fatalf("PATCH body %q, If-Match %q", fake.patches[0], fake.ifMatch[0])
	}

	err = client.rename(t.Context(), req, "bmc-new", true)
	if err != nil || fake.patches[1] != `{"HostName":"bmc-new"}` {
		t.Fatalf("name-only PATCH = %q, %v", fake.patches[1], err)
	}
}

func TestRenameTellsANameTheBMCKept(t *testing.T) {
	t.Parallel()

	_, address, caFile := newFake(t)
	req, out := request(t, address, caFile, nil)

	client, err := newRedfish(req)
	if err != nil {
		t.Fatal(err)
	}

	err = client.waitName(t.Context(), req, "BMC-OLD", time.Millisecond, time.Minute)
	if err != nil {
		t.Fatalf("the name asked for = %v", err)
	}

	err = client.waitName(t.Context(), req, "bmc-new", time.Millisecond, 0)
	if err == nil || !errors.Is(err, errUnexpected) || !strings.Contains(err.Error(), "kept the name bmc-old") {
		t.Fatalf("a name the BMC kept = %v, output %q", err, out.String())
	}
}

func TestRenameRefusesAnotherAddress(t *testing.T) {
	t.Parallel()

	current := &ethernet{HostName: "bmc", IPv4Addresses: []address{
		{Address: "192.0.2.20", AddressOrigin: "DHCP", Gateway: "", SubnetMask: ""},
	}}

	_, err := renameBody(nil, current, "192.0.2.20", "bmc-new", false)
	if !errors.Is(err, errUnexpected) {
		t.Fatalf("renameBody() for DHCP error = %v; want errUnexpected", err)
	}

	req, _ := request(t, "192.0.2.20", "", map[string]any{"name": "bad name"})

	err = name(t.Context(), req)
	if !errors.Is(err, action.ErrArguments) {
		t.Fatalf("name(bad name) error = %v; want ErrArguments", err)
	}
}

func TestWebListsReferencesAndLogsOut(t *testing.T) {
	t.Parallel()

	fake, address, caFile := newFake(t)
	req, out := request(t, address, caFile, map[string]any{"paths": []string{"/cgi/url_redirect.cgi?url_name=sys"}})

	output := finish(t, req, out, webGet(t.Context(), req))
	if !strings.Contains(output, "csrf: true") ||
		!strings.Contains(output, "js/fw.js url_name=sys url_redirect.cgi\n") ||
		fake.logouts != 1 {
		t.Fatalf("web output = %q, logouts %d", output, fake.logouts)
	}
}

// A width that ends inside the token must not show the part before it.
func TestWebCutsLinesAfterHidingTheToken(t *testing.T) {
	t.Parallel()

	const before = `<form action="url_redirect.cgi?url_name=sys">`

	_, address, caFile := newFake(t)
	req, out := request(t, address, caFile, map[string]any{
		"paths": []string{"/cgi/url_redirect.cgi?url_name=sys"}, "show": true, "width": len(before) + len(testCSRF) - 1,
	})

	output := finish(t, req, out, webGet(t.Context(), req))
	if strings.Contains(output, testCSRF[:4]) || !strings.Contains(output, before+"<CSRF>\n") {
		t.Fatalf("web output = %q", output)
	}
}

func TestFirmwarePhasesKeepTheSession(t *testing.T) {
	t.Parallel()

	fake, address, caFile := newFake(t)

	req, out := request(t, address, caFile, map[string]any{phase: "prepare"})
	backups := req.Backups()

	output := finish(t, req, out, firmware(t.Context(), req))
	if !strings.Contains(output, `lock: <LOCK_FW_UPLOAD RES="0"/>`) || fake.ipmi[0] != defaultLock {
		t.Fatalf("prepare output = %q, lock request %v", output, fake.ipmi)
	}

	saved := filepath.Join(backups, "bmc-firmware-bmc1", "main_fw_upload.html")

	page, err := os.ReadFile(saved) //nolint:gosec // Inside the test's own directory.
	if err != nil || strings.Contains(string(page), testCSRF) || !strings.Contains(string(page), "<CSRF>") {
		t.Fatalf("saved page %q, %v", page, err)
	}

	image := filepath.Join(t.TempDir(), "BMC_X11.bin")

	err = os.WriteFile(image, []byte("image"), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	for _, args := range []map[string]any{
		{phase: "ipmi", "op": "FW_UPLOAD.XML", "data": "r=(0,0)"},
		{phase: "upload", "field": "fw_image", "image": image},
		{phase: phaseGet, "path": "/cgi/url_redirect.cgi?url_name=main_fw_upload"},
		{phase: phaseProgress},
	} {
		next, nextOut := request(t, address, caFile, args)
		next.Config.Global.Backups = backups

		output = finish(t, next, nextOut, firmware(t.Context(), next))
		if args[phase] == phaseGet && !strings.Contains(output, "url_name=main_fw_upload\"><CSRF>\n") {
			t.Fatalf("get output = %q", output)
		}
	}

	if fake.ipmi[1] != "op=FW_UPLOAD.XML&r=(0,0)" || len(fake.uploaded) != 1 ||
		fake.uploaded[0] != "BMC_X11.bin:image" || !strings.Contains(output, "<percent>42</percent> (HTTP 200)") {
		t.Fatalf("ipmi %v, uploads %v, progress %q", fake.ipmi, fake.uploaded, output)
	}
}

// An Upgrade the BMC answers with an error status flashes nothing: the phase fails at once, without waiting for a
// reboot that will not come, and keeps the session for another try.
func TestFirmwareFlashFailsOnAnErrorStatus(t *testing.T) {
	t.Parallel()

	_, address, caFile := newFake(t)

	req, out := request(t, address, caFile, map[string]any{phase: "prepare"})
	backups := req.Backups()
	finish(t, req, out, firmware(t.Context(), req))

	// The fake has no oem_firmware_update.cgi and answers it 404.
	flash, flashOut := request(t, address, caFile, map[string]any{phase: "flash", "old_style": true})
	flash.Config.Global.Backups = backups

	err := firmware(t.Context(), flash)
	if !errors.Is(err, errUnexpected) || !strings.Contains(flashOut.String(), "HTTP 404") {
		t.Fatalf("flash answered 404 = %v; output %q", err, flashOut.String())
	}

	_, err = os.Stat(filepath.Join(backups, "bmc-firmware-bmc1", "session.json"))
	if err != nil {
		t.Fatalf("session after a refused flash: %v", err)
	}
}

func TestFirmwareValidatesPhases(t *testing.T) {
	t.Parallel()

	for _, args := range []map[string]any{
		{phase: "erase"},
		{phase: "ipmi"},
		{phase: "upload", "field": "fw_image"},
		{phase: phaseGet, "path": "cgi/ipmi.cgi"},
	} {
		req, _ := request(t, "192.0.2.30", "", args)

		err := firmware(t.Context(), req)
		if !errors.Is(err, action.ErrArguments) {
			t.Fatalf("firmware(%v) error = %v; want ErrArguments", args, err)
		}
	}

	req, _ := request(t, "192.0.2.30", "", map[string]any{phase: phaseProgress})

	err := firmware(t.Context(), req)
	if !errors.Is(err, errNoSession) {
		t.Fatalf("firmware(progress) without prepare error = %v; want errNoSession", err)
	}
}

func TestCheckAsksRedfishWithTheCredentials(t *testing.T) {
	t.Parallel()

	fake, address, caFile := newFake(t)

	req, out := request(t, address, caFile, nil)
	req.Family = bmc.Supermicro

	if output := finish(t, req, out, check(t.Context(), req)); output != "bmc1 (supermicro): web login as admin "+
		"accepted\n" {
		t.Fatalf("check output = %q", output)
	}

	fake.password = "changed"

	err := check(t.Context(), req)
	if err == nil {
		t.Fatal("check with a wrong password succeeded")
	}

	console, _ := request(t, address, caFile, map[string]any{uniform.ParamVia: uniform.ViaConsole})

	err = check(t.Context(), console)
	if !errors.Is(err, action.ErrUnsupported) {
		t.Fatalf("check of the console error = %v", err)
	}
}

// The address of the fake carries a port, which the wait must probe: it answers all the time.
func TestARestartTheBMCIgnoresIsAnError(t *testing.T) {
	t.Parallel()

	_, address, caFile := newFake(t)
	req, out := request(t, address, caFile, nil)

	err := waitReboot(t.Context(), req, time.Millisecond, time.Second)
	if !errors.Is(err, reach.ErrNotDown) {
		t.Fatalf("a BMC that never left the network = %v, output %q; want ErrNotDown", err, out.String())
	}
}

// An expired session gets a page with HTTP 200 for the Upgrade, which flashes nothing: the session file stays for
// another try.
func TestAFlashThatNeverStartsKeepsTheSession(t *testing.T) {
	t.Parallel()

	_, address, caFile := newFakeBehind(t, func(writer http.ResponseWriter, request *http.Request) bool {
		if request.URL.Path != "/cgi/op.cgi" {
			return false
		}

		write(writer, "<html><script>SessionTimeout()</script></html>")

		return true
	})

	req, out := request(t, address, caFile, map[string]any{phase: phasePrepare})
	finish(t, req, out, firmware(t.Context(), req))

	flash, flashOut := request(t, address, caFile, map[string]any{phase: phaseFlash})
	flash.Config.Global.Backups = req.Backups()

	ctx, cancel := context.WithTimeout(t.Context(), 2*time.Second)
	defer cancel()

	err := firmware(ctx, flash)

	_, statErr := os.Stat(filepath.Join(stateDir(flash), "session.json"))
	if err == nil || statErr != nil {
		t.Fatalf("flash = %v, session file %v, output %q", err, statErr, flashOut.String())
	}
}

func TestChangesTheBMCIgnoresAreErrors(t *testing.T) {
	t.Parallel()

	const pxe, fromPXE = "Pxe", "pxe"

	for name, test := range map[string]struct {
		run                  func(context.Context, *action.Request) error
		args                 map[string]any
		target, enabled, led string
	}{
		"boot": {
			run: boot, args: map[string]any{paramTarget: fromPXE}, target: bootNone, enabled: bootDisabled, led: "",
		},
		"boot from a target that is off": {
			run: boot, args: map[string]any{paramTarget: fromPXE}, target: pxe, enabled: bootDisabled, led: "",
		},
		"boot always": {
			run: boot, args: map[string]any{paramTarget: fromPXE, "persistent": true}, target: pxe, enabled: bootOnce,
			led: "",
		},
		"uid": {
			run: uid, args: map[string]any{uniform.ParamState: stateBlink}, target: "", enabled: "", led: powerOff,
		},
		"uid on": {
			run: uid, args: map[string]any{uniform.ParamState: stateOn}, target: "", enabled: "", led: lightBlinking,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			fake, address, caFile := newFakeBehind(t, func(writer http.ResponseWriter, request *http.Request) bool {
				if request.Method != http.MethodPatch {
					return false
				}

				writer.WriteHeader(http.StatusOK)

				return true
			})
			fake.bootTarget, fake.bootEnabled, fake.led = test.target, test.enabled, test.led

			req, out := request(t, address, caFile, test.args)

			err := test.run(t.Context(), req)
			if !errors.Is(err, errUnexpected) {
				t.Fatalf("a change the BMC ignored = %v, output %q", err, out.String())
			}
		})
	}
}

func TestLoginLogsOutWhenTheMenuFails(t *testing.T) {
	t.Parallel()

	fake, address, caFile := newFakeBehind(t, func(_ http.ResponseWriter, request *http.Request) bool {
		if request.URL.Query().Get("url_name") != menuPage {
			return false
		}

		panic(http.ErrAbortHandler)
	})

	req, _ := request(t, address, caFile, nil)

	err := withCGI(t.Context(), req, func(*cgi) error { return nil })
	if err == nil || fake.logouts != 1 {
		t.Fatalf("login with a lost menu = %v after %d logouts", err, fake.logouts)
	}
}

// sessionsBMC gives each login a session of its own, as a BMC does, and forgets those that log out.
type sessionsBMC struct {
	open   map[string]bool
	logins int
	mu     sync.Mutex
	// cut makes the answer of the login end before its page does.
	cut bool
}

func (s *sessionsBMC) serve(writer http.ResponseWriter, request *http.Request) bool {
	s.mu.Lock()
	defer s.mu.Unlock()

	switch {
	case request.URL.Path == "/cgi/login.cgi":
		s.logins++
		sid := "SID" + strconv.Itoa(s.logins)
		s.open[sid] = true
		writer.Header().Add("Set-Cookie", "SID="+sid+"; path=/ ; ;Secure; HttpOnly")

		if s.cut {
			writer.Header().Set("Content-Length", "100")
			write(writer, "<html>")
		}
	case request.URL.Path == "/cgi/logout.cgi":
		cookie, err := request.Cookie("SID")
		if err == nil {
			delete(s.open, cookie.Value)
		}
	case request.URL.Query().Get("url_name") == menuPage:
		write(writer, `<script>SmcCsrfInsert ("CSRF_TOKEN", "`+testCSRF+`");</script>`)
	case request.URL.Path == ipmiPath:
		write(writer, `<LOCK_FW_UPLOAD RES="0"/>`)
	case request.URL.Path == redirectPath:
		write(writer, "<html></html>")
	default:
		return false
	}

	return true
}

// left is how many sessions the BMC still has.
func (s *sessionsBMC) left() int {
	s.mu.Lock()
	defer s.mu.Unlock()

	return len(s.open)
}

func TestASecondPrepareEndsTheSessionOfTheFirst(t *testing.T) {
	t.Parallel()

	sessions := &sessionsBMC{open: map[string]bool{}, logins: 0, mu: sync.Mutex{}, cut: false}
	_, address, caFile := newFakeBehind(t, sessions.serve)

	req, _ := request(t, address, caFile, map[string]any{phase: phasePrepare})
	for range 2 {
		err := firmware(t.Context(), req)
		if err != nil {
			t.Fatal(err)
		}
	}

	if left := sessions.left(); left != 1 {
		t.Fatalf("%d sessions open on the BMC after two prepares; want the last one", left)
	}
}

func TestALoginCutAfterItsSessionLogsOut(t *testing.T) {
	t.Parallel()

	sessions := &sessionsBMC{open: map[string]bool{}, logins: 0, mu: sync.Mutex{}, cut: true}
	_, address, caFile := newFakeBehind(t, sessions.serve)
	req, _ := request(t, address, caFile, nil)

	err := withCGI(t.Context(), req, func(*cgi) error { return nil })
	if err == nil || sessions.left() != 0 {
		t.Fatalf("a login cut short = %v with %d sessions left on the BMC; want none", err, sessions.left())
	}
}

// The BMC refuses with the status of its answer, as it does a request without its token.
func TestTheFirmwarePhasesFailWithTheStatusOfTheBMC(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		args    map[string]any
		refused string
	}{
		{refused: ipmiPath, args: map[string]any{phase: phasePrepare}},
		{refused: "/cgi/url_redirect.cgi?url_name=main_fw_upload", args: map[string]any{phase: phasePrepare}},
		{refused: ipmiPath, args: map[string]any{phase: phaseIPMI, paramOp: "FW_UPLOAD.XML", paramData: "r=(0,0)"}},
		{refused: "/cgi/upgrade_process.cgi", args: map[string]any{phase: phaseProgress}},
		{refused: "/cgi/other.cgi", args: map[string]any{phase: phaseGet, paramPath: "/cgi/other.cgi"}},
	} {
		refuse := test.args[phase] == phasePrepare
		_, address, caFile := newFakeBehind(t, func(writer http.ResponseWriter, request *http.Request) bool {
			if !refuse || !strings.HasPrefix(request.URL.RequestURI(), test.refused) {
				return false
			}

			http.Error(writer, "Access denied", http.StatusForbidden)

			return true
		})

		first, _ := request(t, address, caFile, map[string]any{phase: phasePrepare})

		err := firmware(t.Context(), first)
		if !refuse {
			if err != nil {
				t.Fatal(err)
			}

			refuse = true
			next, _ := request(t, address, caFile, test.args)
			next.Config.Global.Backups = first.Backups()
			err = firmware(t.Context(), next)
		}

		if err == nil || !strings.Contains(err.Error(), "HTTP 403") {
			t.Errorf("%v with %s refused = %v; want its status", test.args[phase], test.refused, err)
		}
	}
}
