package phone

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"html"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"syscall"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/secret"
	"github.com/inode64/netbrida/internal/transport/web"
)

// Pages of the web of Grandstream HT81x adapters.
const (
	gsLoginPage = "/cgi-bin/login"
	gsLogin     = "/cgi-bin/dologin"
	gsStatus    = "/cgi-bin/index"
	gsBasic     = "/cgi-bin/config2"
	gsUpdate    = "/cgi-bin/update"
	gsReboot    = "/cgi-bin/rs"
	gsFirmware  = "/cgi-bin/upload_firmware"
	gsConfig    = "/cgi-bin/upload_cfg"
	gsDownload  = "/cgi-bin/download_cfg"
	// gsKey is the hidden gnkey every form of the web carries.
	gsKey     = "0b82"
	gsSession = "session_id"
	// gsToken is the hidden field of the token that firmware 1.0.39 and later want with the login and with
	// each change.
	gsToken = "session_token"
	// gsUser is the user field of the login page of firmware 1.0.39 and later.
	gsUser = "username"
	// gsEncode is the call of the script of the login page that sends the password in base64.
	gsEncode = "btoa("
	// gsIPMode is the P value of how the adapter takes its address: 0 by DHCP.
	gsIPMode = "P8"
	gsDHCP   = "0"
	gsHTTP   = "80"
	gsHTTPS  = "443"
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
	// gsProgram, gsUptime, gsMAC, gsModel and gsIPv4 find the values of the status rows, whose labels follow
	// the adapter's language from firmware 1.0.39 on.
	gsProgram = regexp.MustCompile(`Program --\s*([0-9.]+)`)
	gsUptime  = regexp.MustCompile(`\bup\s+(.+)$`)
	gsMAC     = regexp.MustCompile(`^((?:[0-9A-Fa-f]{2}:){5}[0-9A-Fa-f]{2})$`)
	gsModel   = regexp.MustCompile(`^(HT\d+\w*)$`)
	gsIPv4    = regexp.MustCompile(`^(\d{1,3}(?:\.\d{1,3}){3})$`)
	gsTag     = regexp.MustCompile(`<[^>]*>`)
	// gsInput, gsSelect and gsOption read the controls of a settings page.
	gsInput     = regexp.MustCompile(`(?is)<input\b[^>]*>`)
	gsSelect    = regexp.MustCompile(`(?is)<select\b([^>]*)>(.*?)</select>`)
	gsOption    = regexp.MustCompile(`(?is)<option\b([^>]*)>`)
	gsAttribute = regexp.MustCompile(`(?is)\b(name|type|value)\s*=\s*(?:"([^"]*)"|([^\s>]+))`)
	gsChosen    = regexp.MustCompile(`(?i)\b(checked|selected)\b`)
	gsPValue    = regexp.MustCompile(`^P\d+$`)
)

// gsIdle are the hook states of a port without a call: On Hook in English, and Conectado in Spanish, as
// firmware 1.0.39 writes it. Any other state counts as a call, so that a change never cuts one whatever the
// language says.
func gsIdle() []string { return []string{"on hook", "conectado"} }

// errOthers reports a change that moved settings the function did not ask for.
var errOthers = errors.New("the adapter changed other settings too")

// grandstream is the web of a Grandstream HT81x adapter, logged in: a session cookie and forms of P values.
// dhcp is the address mode the last read of the basic settings found, which picks the DNS fields, and token
// the session_token they carry, empty on firmware before 1.0.39, which masker hides.
type grandstream struct {
	web    *web.Session
	masker *secret.Masker
	token  string
	dhcp   bool
}

//nolint:ireturn // The web functions take any phone's web.
func openGrandstream(ctx context.Context, req *action.Request, password string) (managed, error) {
	session, err := web.NewWithTLS(req.Address(), req.Device.TLS.CAFile, req.Device.TLS.SkipVerify)
	if err != nil {
		return nil, err
	}

	page, err := session.Get(ctx, gsLoginPage)
	// An adapter set to HTTPS only refuses HTTP, or answers it with an error or a redirection when the address names
	// the port; the login page asks for no password.
	if errors.Is(err, syscall.ECONNREFUSED) || err == nil && page.Status != http.StatusOK {
		session.UseHTTPS()

		page, err = session.Get(ctx, gsLoginPage)
	}

	if err != nil {
		return nil, err
	}

	if page.Status != http.StatusOK {
		return nil, fmt.Errorf("%w: the login page answered HTTP %d", errAnswer, page.Status)
	}

	req.Masker.Add(base64.StdEncoding.EncodeToString([]byte(password)), "<PASSWORD>")

	response, err := session.Post(ctx, gsLogin, gsLoginForm(page.Text(), req.User(), password))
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

	return &grandstream{web: session, masker: req.Masker, token: "", dhcp: true}, nil
}

// gsLoginForm is what the login page sends: the password alone, or as firmware 1.0.39 and later ask, also
// the user and the page's session_token, with the password in base64.
func gsLoginForm(page, user, password string) web.Form {
	form := web.Values("Login", "Login", "gnkey", gsKey)

	if token, found := gsInputValue(page, gsToken); found {
		form.Add(gsToken, token)
	}

	if _, found := gsInputValue(page, gsUser); found {
		form.Add(gsUser, user)
	}

	if strings.Contains(page, gsEncode) {
		password = base64.StdEncoding.EncodeToString([]byte(password))
	}

	form.Add("P2", password)

	return form
}

// gsInputValue finds the value of the input of page called name.
func gsInputValue(page, name string) (string, bool) {
	for _, input := range gsInput.FindAllString(page, -1) {
		attributes := gsAttributes(input)
		if attributes["name"] == name {
			return attributes["value"], true
		}
	}

	return "", false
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

// withToken adds the session's token to path, as the upload pages of firmware 1.0.39 and later do.
func (g *grandstream) withToken(path string) string {
	if g.token == "" {
		return path
	}

	return path + "?" + gsToken + "=" + url.QueryEscape(g.token)
}

func (g *grandstream) traits() traits {
	port := gsHTTP
	if g.web.HTTPS() {
		port = gsHTTPS
	}

	return traits{port: port, servers: len(g.servers()), dnsReboot: true}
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
	values := []string{}

	for _, match := range gsField.FindAllStringSubmatch(page, -1) {
		values = append(values, cellText(match[2]))
	}

	current := &state{
		model: strings.TrimSpace("Grandstream " + gsFind(values, gsModel)), firmware: gsFind(values, gsProgram),
		mac: gsFind(values, gsMAC), uptime: gsFind(values, gsUptime), address: gsFind(values, gsIPv4), mask: "",
		gateway: "", dns: nil, lines: nil, talking: false,
	}

	for _, port := range gsPort.FindAllStringSubmatch(page, -1) {
		hook := strings.ToLower(cellText(port[2]))
		current.talking = current.talking || !slices.Contains(gsIdle(), hook)
		current.lines = append(current.lines, line{
			name: port[1], user: cellText(port[3]), server: "", state: strings.ToLower(cellText(port[4])) + ", " + hook,
		})
	}

	// Without a port nothing tells whether a call is in progress, which a reboot would cut.
	if len(current.lines) == 0 {
		return nil, fmt.Errorf("%w: %s lists no FXS port", errAnswer, gsStatus)
	}

	return current, nil
}

// gsFind is the group of pattern in the first of values that matches it.
func gsFind(values []string, pattern *regexp.Regexp) string {
	for _, value := range values {
		if match := pattern.FindStringSubmatch(value); match != nil {
			return match[1]
		}
	}

	return ""
}

// reboot loads the restart page, or with firmware 1.0.39 and later posts its form with the token.
func (g *grandstream) reboot(ctx context.Context) error {
	_, err := g.basic(ctx)
	if err != nil {
		return err
	}

	if g.token == "" {
		_, err = g.get(ctx, gsReboot)

		return err
	}

	response, err := g.web.Post(ctx, gsReboot, web.Values(gsToken, g.token))
	if err != nil {
		return err
	}

	if !response.Success() {
		return fmt.Errorf("%w: %s answered HTTP %d", errAnswer, gsReboot, response.Status)
	}

	return nil
}

// send posts parts as the upload pages do, with the session's token, and checks the adapter took them.
func (g *grandstream) send(ctx context.Context, path string, parts []web.Part) error {
	_, err := g.basic(ctx)
	if err != nil {
		return err
	}

	response, err := g.web.PostMultipart(ctx, g.withToken(path), parts, web.Timeout(upgradeDown))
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

// basic reads the basic settings, their address mode and the session's token.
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
	g.token, _ = gsInputValue(page, gsToken)
	g.masker.Add(g.token, "<TOKEN>")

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

	if g.token != "" {
		form.Add(gsToken, g.token)
	}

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

	if response.Status != http.StatusOK || !hasPValues(response.Body) {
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

// hasPValues tells the text configuration of an adapter, a list of P values.
func hasPValues(data []byte) bool { return bytes.HasPrefix(bytes.TrimSpace(data), []byte("P")) }
