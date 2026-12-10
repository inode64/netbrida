package phone

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"html"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/transport/web"
)

// Paths of the servlet web of Yealink T2xG phones.
const (
	servletLogin   = "/servlet?m=mod_listener&p=login&q=login"
	servletLogout  = "/servlet?m=mod_listener&p=login&q=logout"
	servletPage    = "/servlet?m=mod_data&q=load&p="
	servletWrite   = "/servlet?m=mod_data&q=write&p="
	servletTalking = "/servlet?m=mod_webd&p=talking"
	servletReboot  = "/servlet?m=mod_upgrade&q=reboot"
	servletPrepare = "/servlet?m=mod_upgrade&q=beforeupgrade"
	servletUpgrade = "/servlet?m=mod_upgrade&q=upgrade&native=true"
	servletAging   = "/servlet?m=mod_data&q=checkAging"
	servletExport  = "/servlet?m=mod_configfile&q=exportconfigbin"
	servletImport  = "/servlet?m=mod_res&p=upload&type=config"
	servletSession = "JSESSIONID"
	servletPort    = "80"
	// servletTLSPort serves the servlet web of firmware 69.86 and later, which jumps there from HTTP.
	servletTLSPort  = "443"
	servletUpload   = "UploadName"
	servletStatus   = "status"
	servletNetwork  = "network"
	servletDone     = "done"
	servletImageMax = "100MB"
	servletConfMax  = "5MB"
	// servletReady is the answer of beforeupgrade when the phone can take an image.
	servletReady = "0"
	// keyBytes is the size of the AES key and iv the login sends, encrypted with RSA.
	keyBytes = 16
	// pageHead is how much of an answer tells a page from a file.
	pageHead = 512
)

var (
	// servletToken is the token every POST of the servlet web carries.
	servletToken = regexp.MustCompile(`g_strToken\s*=\s*"([^"]*)"`)
	// servletResult is the JSON a servlet answer carries in its _RES_INFO_ element.
	servletResult = regexp.MustCompile(`(?s)id="_RES_INFO_"[^>]*>(.*?)</div>`)
	// servletCell is an element of the status page named by its id.
	servletCell = regexp.MustCompile(`<\w+[^>]*\bid="([^"]+)"[^>]*>([^<]*)<`)
	// servletVariable is a string variable of a page script.
	servletVariable = regexp.MustCompile(`var (g_\w+)\s*=\s*"([^"]*)"`)
	// servletAccounts is the state of the accounts on the status page, a JSON text in a JavaScript string.
	servletAccounts = regexp.MustCompile(`g_dataAccStatus\s*=\s*g_json\.ParseJSON\("((?:[^"\\]|\\.)*)"\)`)
	// servletInput is an input of a settings page, whose dvalue holds the current value.
	servletInput = regexp.MustCompile(`<input\b[^>]*>`)
	servletName  = regexp.MustCompile(`\bname="([^"]*)"`)
	servletValue = regexp.MustCompile(`\bdvalue="([^"]*)"`)
	// jsEscape is an escaped character of a JavaScript string.
	jsEscape = regexp.MustCompile(`\\(.)`)
)

// yealinkServlet is the servlet web of a Yealink T2xG phone, logged in. Each POST carries the token of its
// pages and each upload its size limit encrypted with the web's public key, after the session when the login
// form set one. After a reboot, an upgrade or a restore the session is gone with the phone's start.
type yealinkServlet struct {
	web               *web.Session
	modulus, exponent string
	token             string
	// withSession reports a login form that set the session, as firmware before 69.86 does: the password and
	// the upload limits are sealed with it. 69.86 sets none and encrypts them alone with RSA.
	withSession bool
	gone        bool
}

func loginServlet(
	ctx context.Context, req *action.Request, session *web.Session, password, page string,
) (*yealinkServlet, error) {
	modulus := rsaModulus.FindStringSubmatch(page)
	exponent := rsaExponent.FindStringSubmatch(page)
	sessionID := session.Cookie(servletSession)

	if modulus == nil || exponent == nil {
		return nil, fmt.Errorf("%w: the login form gave no key", errAnswer)
	}

	phone := &yealinkServlet{
		web: session, modulus: modulus[1], exponent: exponent[1], token: "", withSession: sessionID != "",
		gone: false,
	}

	form, err := phone.loginForm(req.User(), password, sessionID)
	if err != nil {
		return nil, err
	}

	response, err := session.Post(ctx, servletLogin, form)
	if err != nil {
		return nil, err
	}

	var answer struct {
		Status string `json:"authstatus"`
	}

	err = servletJSON(response, &answer)
	if err != nil {
		return nil, err
	}

	if answer.Status != servletDone {
		return nil, fmt.Errorf("%w: authstatus %s", errLogin, answer.Status)
	}

	// Every POST needs the token of the pages.
	_, err = phone.page(ctx, servletStatus)
	if err != nil {
		_ = phone.Close(ctx) //nolint:errcheck // The page error tells more.

		return nil, err
	}

	// Firmware 69.86 sets the session only with the login.
	req.Masker.Add(session.Cookie(servletSession), "<SESSION>")
	req.Masker.Add(phone.token, "<TOKEN>")

	return phone, nil
}

// Close logs out, unless the phone is restarting.
func (y *yealinkServlet) Close(ctx context.Context) error {
	if y.gone {
		return nil
	}

	_, err := y.web.Get(ctx, servletLogout)

	return err
}

// loginForm encrypts the password as the login page does: AES under a random key and iv, which travel
// encrypted with RSA, over a random number and the session; or, without a session, RSA alone.
func (y *yealinkServlet) loginForm(user, password, sessionID string) (web.Form, error) {
	if !y.withSession {
		sealed, err := encryptRSA(y.modulus, y.exponent, []byte(password))
		if err != nil {
			return nil, err
		}

		return web.Values("username", user, "pwd", sealed), nil
	}

	key, err := randomHex(keyBytes)
	if err != nil {
		return nil, err
	}

	vector, err := randomHex(keyBytes)
	if err != nil {
		return nil, err
	}

	nonce, err := randomFraction()
	if err != nil {
		return nil, err
	}

	secret, err := encryptAES(key, vector, []byte(nonce+";"+sessionID+";"+password))
	if err != nil {
		return nil, err
	}

	sealedKey, err := encryptRSA(y.modulus, y.exponent, []byte(key))
	if err != nil {
		return nil, err
	}

	sealedIV, err := encryptRSA(y.modulus, y.exponent, []byte(vector))
	if err != nil {
		return nil, err
	}

	return web.Values("username", user, "pwd", secret, "rsakey", sealedKey, "rsaiv", sealedIV), nil
}

// servletJSON decodes the JSON of the _RES_INFO_ element of an answer.
func servletJSON(response *web.Response, result any) error {
	match := servletResult.FindSubmatch(response.Body)
	if response.Status != http.StatusOK || match == nil {
		return fmt.Errorf("%w: HTTP %d without a result", errAnswer, response.Status)
	}

	err := json.Unmarshal(bytes.TrimSpace(match[1]), result)
	if err != nil {
		return fmt.Errorf("%w: result %q: %w", errAnswer, bytes.TrimSpace(match[1]), err)
	}

	return nil
}

// page loads a settings page and keeps its token.
func (y *yealinkServlet) page(ctx context.Context, name string) (string, error) {
	response, err := y.web.Get(ctx, servletPage+name)
	if err != nil {
		return "", err
	}

	text := response.Text()

	token := servletToken.FindStringSubmatch(text)
	if response.Status != http.StatusOK || token == nil {
		return "", fmt.Errorf("%w: page %s answered HTTP %d without its token", errAnswer, name, response.Status)
	}

	y.token = token[1]

	return text, nil
}

// post sends form with the token, as the pages' ajax does.
func (y *yealinkServlet) post(ctx context.Context, path string, form web.Form) (*web.Response, error) {
	form.Add("token", y.token)

	response, err := y.web.Post(ctx, path, form)
	if err != nil {
		return nil, err
	}

	if !response.Success() {
		return nil, fmt.Errorf("%w: %s answered HTTP %d", errAnswer, path, response.Status)
	}

	return response, nil
}

func (y *yealinkServlet) status(ctx context.Context) (*state, error) {
	page, err := y.page(ctx, servletStatus)
	if err != nil {
		return nil, err
	}

	cells := map[string]string{}
	for _, match := range servletCell.FindAllStringSubmatch(page, -1) {
		cells[match[1]] = strings.TrimSpace(html.UnescapeString(match[2]))
	}

	for _, match := range servletVariable.FindAllStringSubmatch(page, -1) {
		cells[match[1]] = match[2]
	}

	current := &state{
		model: "Yealink " + cells["g_phonetype"], firmware: cells["PhoneFirmware"], mac: macText(cells["g_mac"]),
		uptime: "", address: cells["tdWANIP"], mask: cells["tdSubnetMask"], gateway: cells["tdGateway"],
		dns: nil, lines: servletLines(page), talking: false,
	}

	// Firmware 69.86 writes the MAC address only in the table, already with colons.
	if current.mac == "" {
		current.mac = cells["tdMACAddress"]
	}

	seconds, bad := strconv.ParseInt(cells["tdPowerOnTime"], 10, 64)
	if bad == nil {
		current.uptime = uniform.Duration(seconds)
	}

	for _, name := range []string{"tdPrimaryDNS", "tdSecondaryDNS"} {
		if cells[name] != "" {
			current.dns = append(current.dns, cells[name])
		}
	}

	talk, err := y.web.Get(ctx, servletTalking)
	if err != nil {
		return nil, err
	}

	var call struct {
		Talking *string `json:"talking"`
	}

	// Without it a reboot could cut a call: no answer is no answer.
	err = servletJSON(talk, &call)
	if err != nil || call.Talking == nil {
		return nil, fmt.Errorf("%w: the talking query gave no call state (HTTP %d)", errAnswer, talk.Status)
	}

	current.talking = *call.Talking == enabled

	return current, nil
}

// servletLines reads the accounts of the status page, each user@server:state or 0 when off.
func servletLines(page string) []line {
	match := servletAccounts.FindStringSubmatch(page)
	if match == nil {
		return nil
	}

	var accounts map[string]string

	err := json.Unmarshal([]byte(jsEscape.ReplaceAllString(match[1], "$1")), &accounts)
	if err != nil {
		return nil
	}

	var lines []line

	for index := 1; index <= len(accounts); index++ {
		value := accounts["Account"+strconv.Itoa(index)]
		if value == "" || value == disabled {
			continue
		}

		address, code, found := strings.CutLast(value, ":")
		if !found {
			address, code = value, ""
		}

		user, server, _ := strings.Cut(address, "@")
		lines = append(lines, line{name: strconv.Itoa(index), user: user, server: server, state: yealinkState(code)})
	}

	return lines
}

// macText writes twelve hexadecimal digits as a MAC address.
func macText(digits string) string {
	if !macDigits(digits) {
		return digits
	}

	pairs := make([]string, 0, macLength/2) //nolint:mnd // Two digits a byte.
	for index := 0; index < macLength; index += 2 {
		pairs = append(pairs, strings.ToUpper(digits[index:index+2]))
	}

	return strings.Join(pairs, ":")
}

// reboot asks the phone to restart. A T27G with 69.84.0.15 answered it with HTTP 404 and restarted all the same,
// so that answer is taken too: the wait for the web to go and come back tells whether it restarted.
func (y *yealinkServlet) reboot(ctx context.Context) error {
	form := web.Form{}
	form.Add("token", y.token)

	response, err := y.web.Post(ctx, servletReboot, form)
	if err != nil {
		return err
	}

	if !response.Success() && response.Status != http.StatusNotFound {
		return fmt.Errorf("%w: %s answered HTTP %d", errAnswer, servletReboot, response.Status)
	}

	y.gone = true

	return nil
}

// sealedLimit is the size limit an upload declares, encrypted as the pages do: after the session, if the login
// form set one.
func (y *yealinkServlet) sealedLimit(limit string) (string, error) {
	if !y.withSession {
		return encryptRSA(y.modulus, y.exponent, []byte(limit))
	}

	return encryptRSA(y.modulus, y.exponent, []byte(y.web.Cookie(servletSession)+";"+limit))
}

// upload sends data as the file input of an upload page and decodes the result: the pages take a result of
// false, large or noparam, or a negative res of the firmware upload, as a failure.
func (y *yealinkServlet) upload(ctx context.Context, path, limit, name string, data []byte) error {
	sealed, err := y.sealedLimit(limit)
	if err != nil {
		return err
	}

	response, err := y.web.PostMultipart(ctx, path+"&maxlength="+url.QueryEscape(sealed),
		[]web.Part{web.FileData(servletUpload, name, data)}, web.Timeout(upgradeDown))
	if err != nil {
		return err
	}

	var result struct {
		Result any `json:"result"`
		Res    any `json:"res"`
	}

	err = servletJSON(response, &result)
	if err != nil {
		return err
	}

	code, numeric := strconv.Atoi(fmt.Sprint(result.Res))

	switch fmt.Sprint(result.Result) {
	case "false", "large", "noparam":
		return fmt.Errorf("%w: the phone refused %s: %v", errAnswer, name, result.Result)
	default:
		if numeric == nil && code < 0 {
			return fmt.Errorf("%w: the phone refused %s: error %d", errAnswer, name, code)
		}

		y.gone = true

		return nil
	}
}

// upgrade asks the phone whether it can take an image, as the upgrade page does, and sends it. A T27G with
// 69.84.0.15 answers beforeupgrade in the _RES_INFO_ element, as the other calls of the servlet.
func (y *yealinkServlet) upgrade(ctx context.Context, name string, image []byte) error {
	response, err := y.post(ctx, servletPrepare, web.Form{})
	if err != nil {
		return err
	}

	var ready any

	err = servletJSON(response, &ready)
	if err != nil {
		return err
	}

	if fmt.Sprint(ready) != servletReady {
		return fmt.Errorf("%w: the phone is not ready for an upgrade (%v)", errAnswer, ready)
	}

	err = y.upload(ctx, servletUpgrade, servletImageMax, name, image)
	// A T27G with 69.84.0.15 closes the connection without an answer once it has the whole image, and writes
	// it: the wait for its restart and the version it comes back with tell whether it took it.
	if errors.Is(err, io.EOF) {
		y.gone = true

		return nil
	}

	return err
}

// settings reads the current values of the inputs of a settings page.
func (y *yealinkServlet) settings(ctx context.Context, name string) (map[string]string, error) {
	page, err := y.page(ctx, name)
	if err != nil {
		return nil, err
	}

	values := map[string]string{}

	for _, input := range servletInput.FindAllString(page, -1) {
		field := servletName.FindStringSubmatch(input)
		value := servletValue.FindStringSubmatch(input)

		if field != nil && value != nil {
			values[field[1]] = html.UnescapeString(value[1])
		}
	}

	return values, nil
}

func (y *yealinkServlet) dns(ctx context.Context) (*dnsSetting, error) {
	values, err := y.settings(ctx, servletNetwork)
	if err != nil {
		return nil, err
	}

	if _, found := values[yealinkWanType]; !found {
		return nil, fmt.Errorf("%w: the network page has no %s", errAnswer, yealinkWanType)
	}

	return yealinkDNS(values), nil
}

func (y *yealinkServlet) setDNS(ctx context.Context, setting *dnsSetting) error {
	current, err := y.settings(ctx, servletNetwork)
	if err != nil {
		return err
	}

	// The page sends only the fields that changed.
	form := web.Form{}
	wanted := yealinkDNSValues(setting)

	for _, name := range []string{yealinkStaticDNS, yealinkPrimaryDNS, yealinkSecondaryDNS} {
		value, set := wanted[name]
		if set && value != current[name] {
			form.Add(name, value)
		}
	}

	if len(form) == 0 {
		return nil
	}

	_, err = y.post(ctx, servletWrite+servletNetwork, form)

	return err
}

func (y *yealinkServlet) backup(ctx context.Context) ([]byte, error) {
	_, err := y.web.Get(ctx, servletAging)
	if err != nil {
		return nil, err
	}

	response, err := y.web.PostMultipart(ctx, servletExport, nil)
	if err != nil {
		return nil, err
	}

	if response.Status != http.StatusOK ||
		bytes.Contains(bytes.ToLower(response.Body[:min(len(response.Body), pageHead)]), []byte("<html")) {
		return nil, fmt.Errorf("%w: HTTP %d instead of config.bin", errAnswer, response.Status)
	}

	return response.Body, nil
}

func (y *yealinkServlet) restore(ctx context.Context, data []byte) error {
	return y.upload(ctx, servletImport, servletConfMax, "config.bin", data)
}

func (y *yealinkServlet) traits() traits {
	port := servletPort
	if y.web.HTTPS() {
		port = servletTLSPort
	}

	return traits{
		port: port, backup: yealinkBackup, image: yealinkImage, servers: yealinkServers, dnsReboot: true,
	}
}
