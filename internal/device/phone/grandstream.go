package phone

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"html"
	"net"
	"net/http"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/transport/web"
)

// Pages of the web of Grandstream HT81x adapters.
const (
	gsLogin    = "/cgi-bin/dologin"
	gsStatus   = "/cgi-bin/index"
	gsBasic    = "/cgi-bin/config2"
	gsUpdate   = "/cgi-bin/update"
	gsReboot   = "/cgi-bin/rs"
	gsFirmware = "/cgi-bin/upload_firmware"
	gsConfig   = "/cgi-bin/upload_cfg"
	gsDownload = "/cgi-bin/download_cfg"
	// gsKey is the hidden gnkey every form of the web carries.
	gsKey     = "0b82"
	gsSession = "session_id"
	// gsIPMode is the P value of how the adapter takes its address: 0 by DHCP.
	gsIPMode  = "P8"
	gsDHCP    = "0"
	gsHTTP    = "80"
	gsHTTPS   = "443"
	gsOffHook = "off hook"
	// gsRefused is in the answer of a login with a wrong password.
	gsRefused = "not recognized"
	gsBackup  = ".cfg"
	gsImage   = ".bin"
	// gsZero is an octet of an empty address.
	gsZero = "0"
)

// gsPreferred are the P values of the octets of the DNS servers that override those of DHCP.
func gsPreferred() [][4]string {
	return [][4]string{
		{"P92", "P93", "P94", "P95"},
		{"P5026", "P5027", "P5028", "P5029"},
		{"P5030", "P5031", "P5032", "P5033"},
		{"P5034", "P5035", "P5036", "P5037"},
	}
}

// gsStatic are the P values of the octets of the DNS servers that go with a static address.
func gsStatic() [][4]string {
	return [][4]string{{"P21", "P22", "P23", "P24"}, {"P25", "P26", "P27", "P28"}}
}

var (
	// gsScript is a script of a page, whose document.write rows are for other models.
	gsScript = regexp.MustCompile(`(?is)<script\b.*?</script>`)
	// gsField is a labelled row of the status page.
	gsField = regexp.MustCompile(`(?is)<td[^>]*>\s*<b>([^<:]+):\s*</b>\s*</td>\s*<td[^>]*>(.*?)</td>`)
	// gsPort is a row of the port table of the status page: port, hook, user and registration.
	gsPort = regexp.MustCompile(`(?is)<tr>\s*<td>(FXS \d+)</td>\s*<td><b>([^<]*)</b></td>\s*<td><b>([^<]*)</b>` +
		`</td>\s*<td><b>([^<]*)</b></td>`)
	gsProgram = regexp.MustCompile(`Program --\s*([0-9.]+)`)
	gsUptime  = regexp.MustCompile(`\bup\s+(.+)$`)
	gsTag     = regexp.MustCompile(`<[^>]*>`)
	// gsInput, gsSelect and gsOption read the controls of a settings page.
	gsInput     = regexp.MustCompile(`(?is)<input\b[^>]*>`)
	gsSelect    = regexp.MustCompile(`(?is)<select\b([^>]*)>(.*?)</select>`)
	gsOption    = regexp.MustCompile(`(?is)<option\b([^>]*)>`)
	gsAttribute = regexp.MustCompile(`(?is)\b(name|type|value)\s*=\s*(?:"([^"]*)"|([^\s>]+))`)
	gsChosen    = regexp.MustCompile(`(?i)\b(checked|selected)\b`)
	gsPValue    = regexp.MustCompile(`^P\d+$`)
)

// errOthers reports a change that moved settings the function did not ask for.
var errOthers = errors.New("the adapter changed other settings too")

// grandstream is the web of a Grandstream HT81x adapter, logged in: a session cookie and forms of P values.
// dhcp is the address mode the last read of the basic settings found, which picks the DNS fields.
type grandstream struct {
	web  *web.Session
	dhcp bool
}

//nolint:ireturn // The web functions take any phone's web.
func openGrandstream(ctx context.Context, req *action.Request, password string) (managed, error) {
	session, err := web.NewWithTLS(req.Address(), req.Device.TLS.CAFile, req.Device.TLS.SkipVerify)
	if err != nil {
		return nil, err
	}

	form := web.Values("P2", password, "Login", "Login", "gnkey", gsKey)

	response, err := session.Post(ctx, gsLogin, form)
	// An adapter set to HTTPS only refuses HTTP; a refused connection sent no password.
	if errors.Is(err, syscall.ECONNREFUSED) {
		session.UseHTTPS()

		response, err = session.Post(ctx, gsLogin, form)
	}

	if err != nil {
		return nil, err
	}

	if bytes.Contains(response.Body, []byte(gsRefused)) {
		return nil, fmt.Errorf("%w: the adapter did not recognize the password", errLogin)
	}

	cookie := sessionCookie(response)
	if response.Status != http.StatusOK || cookie == "" {
		return nil, fmt.Errorf("%w: login answered HTTP %d without a session", errAnswer, response.Status)
	}

	req.Masker.Add(cookie, "<SESSION>")

	return &grandstream{web: session, dhcp: true}, nil
}

// sessionCookie is the session the login sets, which the jar keeps for /cgi-bin only.
func sessionCookie(response *web.Response) string {
	for _, line := range response.Header.Values("Set-Cookie") {
		cookie, err := http.ParseSetCookie(line)
		if err == nil && cookie.Name == gsSession {
			return cookie.Value
		}
	}

	return ""
}

// Close does nothing: the web has no logout, and its session expires.
func (*grandstream) Close(context.Context) error { return nil }

func (g *grandstream) traits() traits {
	port := gsHTTP
	if g.web.HTTPS() {
		port = gsHTTPS
	}

	return traits{port: port, backup: gsBackup, image: gsImage, servers: len(g.servers()), dnsReboot: true}
}

// get loads a page of the session.
func (g *grandstream) get(ctx context.Context, path string) (string, error) {
	response, err := g.web.Get(ctx, path)
	if err != nil {
		return "", err
	}

	if response.Status != http.StatusOK || bytes.Contains(response.Body, []byte(gsRefused)) ||
		bytes.Contains(response.Body, []byte(`name="loginForm"`)) {
		return "", fmt.Errorf("%w: %s answered HTTP %d or the login page", errAnswer, path, response.Status)
	}

	return response.Text(), nil
}

// cellText is the text of a cell of a page.
func cellText(cell string) string {
	return strings.Join(strings.Fields(html.UnescapeString(gsTag.ReplaceAllString(cell, " "))), " ")
}

func (g *grandstream) status(ctx context.Context) (*state, error) {
	page, err := g.get(ctx, gsStatus)
	if err != nil {
		return nil, err
	}

	page = gsScript.ReplaceAllString(page, "")
	fields := map[string]string{}

	for _, match := range gsField.FindAllStringSubmatch(page, -1) {
		fields[strings.TrimSpace(match[1])] = cellText(match[2])
	}

	current := &state{
		model: strings.TrimSpace("Grandstream " + fields["Product Model"]), firmware: "",
		mac: fields["MAC Address"], uptime: "", address: fields["WAN IP Address"], mask: "", gateway: "", dns: nil,
		lines: nil, talking: false,
	}

	if program := gsProgram.FindStringSubmatch(fields["Software Version"]); program != nil {
		current.firmware = program[1]
	}

	if uptime := gsUptime.FindStringSubmatch(fields["System Up Time"]); uptime != nil {
		current.uptime = uptime[1]
	}

	for _, port := range gsPort.FindAllStringSubmatch(page, -1) {
		hook := strings.ToLower(cellText(port[2]))
		current.talking = current.talking || hook == gsOffHook
		current.lines = append(current.lines, line{
			name: port[1], user: cellText(port[3]), server: "", state: strings.ToLower(cellText(port[4])) + ", " + hook,
		})
	}

	return current, nil
}

func (g *grandstream) reboot(ctx context.Context) error {
	_, err := g.get(ctx, gsReboot)

	return err
}

// send posts parts as the upload pages do and checks the adapter took them.
func (g *grandstream) send(ctx context.Context, path string, parts []web.Part) error {
	response, err := g.web.PostMultipart(ctx, path, parts, web.Timeout(upgradeDown))
	if err != nil {
		return err
	}

	if !response.Success() || bytes.Contains(bytes.ToLower(response.Body), []byte("fail")) {
		return fmt.Errorf("%w: %s answered HTTP %d: %s", errAnswer, path, response.Status,
			cellText(gsScript.ReplaceAllString(response.Text(), "")))
	}

	return nil
}

func (g *grandstream) upgrade(ctx context.Context, name string, image []byte) error {
	return g.send(ctx, gsFirmware, []web.Part{
		web.FileData("firmware_file", name, image),
		{Name: "Upload", Value: "Upload Firmware", Path: "", File: "", Data: nil},
	})
}

// gsForm reads the values a settings page would send: text inputs, checked radios and chosen options.
func gsForm(page string) map[string]string {
	values := map[string]string{}

	for _, input := range gsInput.FindAllString(page, -1) {
		attributes := gsAttributes(input)
		name := attributes["name"]

		if !gsPValue.MatchString(name) {
			continue
		}

		switch strings.ToLower(attributes["type"]) {
		case "radio", "checkbox":
			if gsChosen.MatchString(input) {
				values[name] = attributes["value"]
			}
		default:
			values[name] = attributes["value"]
		}
	}

	for _, sel := range gsSelect.FindAllStringSubmatch(page, -1) {
		name := gsAttributes("<" + sel[1] + ">")["name"]

		for _, option := range gsOption.FindAllStringSubmatch(sel[2], -1) {
			if gsChosen.MatchString(option[1]) {
				values[name] = gsAttributes("<" + option[1] + ">")["value"]
			}
		}
	}

	return values
}

func gsAttributes(tag string) map[string]string {
	attributes := map[string]string{}

	for _, match := range gsAttribute.FindAllStringSubmatch(tag, -1) {
		value := match[2]
		if value == "" {
			value = match[3]
		}

		attributes[strings.ToLower(match[1])] = html.UnescapeString(value)
	}

	return attributes
}

// gsAddress joins the octets of a server, empty when unset.
func gsAddress(values map[string]string, octets [4]string) string {
	parts := make([]string, 0, len(octets))
	for _, name := range octets {
		parts = append(parts, values[name])
	}

	address := net.ParseIP(strings.Join(parts, ".")).To4()
	if address == nil || address.IsUnspecified() {
		return ""
	}

	return address.String()
}

// servers are the DNS servers the basic settings use for the address mode.
func (g *grandstream) servers() [][4]string {
	if g.dhcp {
		return gsPreferred()
	}

	return gsStatic()
}

func (g *grandstream) basic(ctx context.Context) (map[string]string, error) {
	page, err := g.get(ctx, gsBasic)
	if err != nil {
		return nil, err
	}

	values := gsForm(page)
	if _, found := values[gsIPMode]; !found {
		return nil, fmt.Errorf("%w: the basic settings have no %s", errAnswer, gsIPMode)
	}

	g.dhcp = values[gsIPMode] == gsDHCP

	return values, nil
}

func (g *grandstream) dns(ctx context.Context) (*dnsSetting, error) {
	values, err := g.basic(ctx)
	if err != nil {
		return nil, err
	}

	setting := &dnsSetting{servers: nil, dhcp: g.dhcp}

	for _, octets := range g.servers() {
		if address := gsAddress(values, octets); address != "" {
			setting.servers = append(setting.servers, address)
		}
	}

	return setting, nil
}

// setDNS posts the DNS servers alone, as an update of the basic settings, and checks nothing else moved.
func (g *grandstream) setDNS(ctx context.Context, setting *dnsSetting) error {
	before, err := g.basic(ctx)
	if err != nil {
		return err
	}

	form := web.Form{}
	changed := map[string]string{}

	for index, octets := range g.servers() {
		parts := []string{gsZero, gsZero, gsZero, gsZero}
		if index < len(setting.servers) {
			parts = strings.Split(setting.servers[index], ".")
		}

		for position, name := range octets {
			form.Add(name, parts[position])
			changed[name] = parts[position]
		}
	}

	form.Add("gnkey", gsKey)
	form.Add("update", "Update")

	response, err := g.web.Post(ctx, gsUpdate, form)
	if err != nil {
		return err
	}

	if !response.Success() {
		return fmt.Errorf("%w: %s answered HTTP %d", errAnswer, gsUpdate, response.Status)
	}

	after, err := g.basic(ctx)
	if err != nil {
		return err
	}

	return compareSettings(before, after, changed)
}

// compareSettings fails when after differs from before beyond changed.
func compareSettings(before, after, changed map[string]string) error {
	var moved []string

	for name, value := range after {
		if _, asked := changed[name]; !asked && before[name] != value {
			moved = append(moved, name+": "+strconv.Quote(before[name])+" -> "+strconv.Quote(value))
		}
	}

	for name := range before {
		if _, kept := after[name]; !kept {
			moved = append(moved, name+": gone")
		}
	}

	if len(moved) > 0 {
		slices.Sort(moved)

		return fmt.Errorf("%w: %s", errOthers, strings.Join(moved, "; "))
	}

	return nil
}

func (g *grandstream) backup(ctx context.Context) ([]byte, error) {
	response, err := g.web.Get(ctx, gsDownload)
	if err != nil {
		return nil, err
	}

	if response.Status != http.StatusOK || !bytes.HasPrefix(bytes.TrimSpace(response.Body), []byte("P")) {
		return nil, fmt.Errorf("%w: %s answered HTTP %d without P values", errAnswer, gsDownload, response.Status)
	}

	return response.Body, nil
}

// restore uploads the configuration and then reboots, so the adapter applies it whether or not the upload
// restarts it.
func (g *grandstream) restore(ctx context.Context, data []byte) error {
	err := g.send(ctx, gsConfig, []web.Part{
		web.FileData("cfg_file", "config.cfg", data),
		{Name: "Upload", Value: "Upload Configuration", Path: "", File: "", Data: nil},
	})
	if err != nil {
		return err
	}

	_ = g.reboot(ctx) //nolint:errcheck // An adapter already restarting answers nothing.

	return nil
}
