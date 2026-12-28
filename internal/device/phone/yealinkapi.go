package phone

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/transport/web"
)

// Paths of the JSON API the web of Yealink T4xU and later phones calls.
const (
	apiInfo     = "/api/common/info"
	apiLogin    = "/api/auth/login"
	apiLogout   = "/api/auth/logout"
	apiRead     = "/api/inner/readconfig"
	apiWrite    = "/api/inner/writeconfig"
	apiReboot   = "/api/system/reboot"
	apiApply    = "/api/common/applycacheconfig"
	apiPrepare  = "/api/upgrade/beforeupgrade"
	apiUpgrade  = "/api/upgrade/upgrade"
	apiConfig   = "/api/diagnosis/configbin/file"
	apiEncrypt  = "__WUI_ENC__:"
	apiIDs      = "idlist"
	apiOK       = "ok"
	apiPort     = "443"
	apiPageNet  = "NetworkGeneral"
	apiPageStat = "StatusGeneral"
	apiPageFW   = "SettingUpgrade"
	apiPageCfg  = "SettingConfig"
)

// cachedWeb is the first version of the web that keeps network changes until they are applied, and applies
// them without a reboot.
const cachedWeb = 86

// The upload page sends a file in the field file, and a firmware image bigger than chunkMinimum in chunks
// when the phone asks for them, as its bUpgradeUseChunk says, which it does unless it says false.
const (
	apiFile      = "file"
	chunkMinimum = 2 << 20
	chunkPart    = "chunk"
)

// yealinkAPI is the web of a Yealink T4xU or later phone, logged in. Its pages name themselves in the p query
// of each call, which the phone checks against the rights of the user, and send the session's token: newer
// firmware reads it from the X-CSRFToken header and older from the token query. With cached, a network
// change waits in a cache until applied, as the Apply button of the network pages does, and needs no reboot.
// After a reboot, an upgrade or a restore the session is gone with the phone's start.
type yealinkAPI struct {
	web    *web.Session
	token  string
	cached bool
	chunks bool
	gone   bool
}

// apiAnswer is the envelope of every answer: data when ret is ok, error otherwise.
type apiAnswer struct {
	Ret   string          `json:"ret"`
	Data  json.RawMessage `json:"data"`
	Error json.RawMessage `json:"error"`
}

func loginAPI(ctx context.Context, req *action.Request, session *web.Session, password string) (*yealinkAPI, error) {
	phone := &yealinkAPI{web: session, token: "", cached: false, chunks: true, gone: false}

	// Without a session the phone answers failed, with its public key in error; firmware older than about
	// 108.86.0.90 gives none and takes the password as it is, over HTTPS.
	answer, err := phone.send(ctx, "", apiInfo, map[string][]string{apiIDs: {"wui.common.rsaN", "wui.common.rsaE"}})
	if err != nil {
		return nil, err
	}

	// The login page reads the key from error.rsaN and error.rsaE, and from the ids asked for when the
	// answer is ok.
	var key struct {
		N      string `json:"rsaN"`            //nolint:tagliatelle // The phone's names.
		E      string `json:"rsaE"`            //nolint:tagliatelle // The phone's names.
		AskedN string `json:"wui.common.rsaN"` //nolint:tagliatelle // The phone's names.
		AskedE string `json:"wui.common.rsaE"` //nolint:tagliatelle // The phone's names.
	}

	body := answer.Error
	if answer.Ret == apiOK {
		body = answer.Data
	}

	_ = json.Unmarshal(body, &key) //nolint:errcheck // No key leaves the password plain.

	modulus, exponent := cmp.Or(key.N, key.AskedN), cmp.Or(key.E, key.AskedE)

	secret := password
	if modulus != "" && exponent != "" {
		secret, err = encryptRSA(modulus, exponent, []byte(password))
		if err != nil {
			return nil, err
		}

		secret = apiEncrypt + secret
	}

	response, err := session.Post(ctx, apiLogin, web.Values("username", req.User(), "pwd", secret))
	if err != nil {
		return nil, action.Logout(ctx, err, phone.Close)
	}

	login, err := decodeAnswer(response)
	if err != nil {
		return nil, action.Logout(ctx, err, phone.Close)
	}

	if login.Ret != apiOK {
		return nil, fmt.Errorf("%w: %s", errLogin, strings.TrimSpace(string(login.Error)))
	}

	err = phone.readToken(ctx)
	if err != nil {
		return nil, action.Logout(ctx, err, phone.Close)
	}

	req.Masker.Add(phone.token, "<TOKEN>")

	return phone, nil
}

// Close logs out, unless the phone is restarting.
func (y *yealinkAPI) Close(ctx context.Context) error {
	if y.gone {
		return nil
	}

	_, err := y.send(ctx, "", apiLogout, nil)

	return err
}

func (y *yealinkAPI) readToken(ctx context.Context) error {
	var info struct {
		Chunks     *bool  `json:"wui.common.bUpgradeUseChunk"`    //nolint:tagliatelle // The phone's names.
		Token      string `json:"wui.common.token"`               //nolint:tagliatelle // The phone's names.
		WebVersion string `json:"wui.device.webbasever"`          //nolint:tagliatelle // The phone's names.
		CacheOff   bool   `json:"wui.device.bDisableCacheConfig"` //nolint:tagliatelle // The phone's names.
	}

	err := y.call(ctx, "", apiInfo, map[string][]string{apiIDs: {"wui"}}, &info)
	if err != nil {
		return err
	}

	if info.Token == "" {
		return fmt.Errorf("%w: no session token after the login", errAnswer)
	}

	version, err := strconv.ParseFloat(info.WebVersion, 64)
	y.token, y.cached = info.Token, err == nil && version >= cachedWeb && !info.CacheOff
	y.chunks = info.Chunks == nil || *info.Chunks

	return nil
}

// options are the query and header of a call made from page.
func (y *yealinkAPI) options(page string) []web.Option {
	query := web.Form{}
	if page != "" {
		query.Add("p", page)
	}

	if y.token != "" {
		query.Add("token", y.token)
	}

	return []web.Option{web.Query(query), web.Header("X-CSRFToken", y.token)}
}

// send posts body as JSON, nil as an empty body, and decodes the envelope.
func (y *yealinkAPI) send(ctx context.Context, page, path string, body any) (*apiAnswer, error) {
	data := []byte{}

	if body != nil {
		var err error

		data, err = json.Marshal(body)
		if err != nil {
			return nil, fmt.Errorf("encode %s: %w", path, err)
		}
	}

	response, err := y.web.PostJSON(ctx, path, data, y.options(page)...)
	if err != nil {
		return nil, err
	}

	return decodeAnswer(response)
}

// call posts body and decodes the data of an ok answer into result.
func (y *yealinkAPI) call(ctx context.Context, page, path string, body, result any) error {
	answer, err := y.send(ctx, page, path, body)
	if err != nil {
		return err
	}

	if answer.Ret != apiOK {
		return fmt.Errorf("%w: %s answered %s %s", errAnswer, path, answer.Ret, strings.TrimSpace(string(answer.Error)))
	}

	if result == nil {
		return nil
	}

	err = json.Unmarshal(answer.Data, result)
	if err != nil {
		return fmt.Errorf("%w: %s: %w", errAnswer, path, err)
	}

	return nil
}

func decodeAnswer(response *web.Response) (*apiAnswer, error) {
	var answer apiAnswer

	err := json.Unmarshal(response.Body, &answer)
	if err != nil || answer.Ret == "" {
		return nil, fmt.Errorf("%w: HTTP %d, not the JSON of the API", errAnswer, response.Status)
	}

	return &answer, nil
}

// apiAccount is one SIP account of the status page.
type apiAccount struct {
	ID        string `json:"id"`
	Type      string `json:"type"`
	Status    string `json:"status"`
	UserName  string `json:"userName"`  //nolint:tagliatelle // The phone's names.
	SIPServer string `json:"sipServer"` //nolint:tagliatelle // The phone's names.
}

func (y *yealinkAPI) status(ctx context.Context) (*state, error) {
	var info map[string]json.RawMessage

	err := y.call(ctx, apiPageStat, apiInfo, map[string][]string{
		apiIDs: {"system", "network", "account.info", "wui.device.bTalking"},
	}, &info)
	if err != nil {
		return nil, err
	}

	text := func(name string) string {
		var value string

		_ = json.Unmarshal(info[name], &value) //nolint:errcheck // A missing field is empty.

		return value
	}

	current := &state{
		model: "Yealink " + text("system.devname"), firmware: text("system.version.firmware"),
		mac: text("network.common.mac"), uptime: "", address: text("network.ipv4.addr"),
		mask: text("network.ipv4.mask"), gateway: text("network.ipv4.gateway"), dns: nil, lines: nil,
		talking: false,
	}

	seconds, bad := strconv.ParseInt(text("system.powerontime"), 10, 64)
	if bad == nil {
		current.uptime = uniform.Duration(seconds)
	}

	for _, name := range []string{"network.ipv4.dns1", "network.ipv4.dns2", "network.ipv4.dns3", "network.ipv4.dns4"} {
		if server := text(name); server != "" {
			current.dns = append(current.dns, server)
		}
	}

	// Without it a reboot could cut a call: no answer is no answer.
	err = json.Unmarshal(info["wui.device.bTalking"], &current.talking)
	if err != nil {
		return nil, fmt.Errorf("%w: the status gives no call state: %w", errAnswer, err)
	}

	var accounts []apiAccount

	_ = json.Unmarshal(info["account.info"], &accounts) //nolint:errcheck // No list is no account.

	for _, account := range accounts {
		if account.Status == disabled && account.UserName == "" {
			continue
		}

		current.lines = append(current.lines, line{
			name: account.ID, user: account.UserName, server: account.SIPServer, state: yealinkState(account.Status),
		})
	}

	return current, nil
}

func (y *yealinkAPI) reboot(ctx context.Context) error {
	err := y.call(ctx, apiPageFW, apiReboot, nil, nil)
	y.gone = err == nil

	return err
}

func (y *yealinkAPI) upgrade(ctx context.Context, name string, image []byte) error {
	var ready string

	err := y.call(ctx, apiPageFW, apiPrepare, nil, &ready)
	if err != nil {
		return err
	}

	if ready != apiOK {
		return fmt.Errorf("%w: the phone is not ready for an upgrade (%s)", errAnswer, ready)
	}

	if y.chunks && len(image) > chunkMinimum {
		err = y.sendChunks(ctx, image)
	} else {
		err = y.upload(ctx, apiUpgrade, name, image)
	}

	if err != nil {
		return err
	}

	y.gone = true

	return nil
}

// upload sends data as the file of an upload page, with the token in its header as the page does.
func (y *yealinkAPI) upload(ctx context.Context, path, name string, data []byte) error {
	response, err := y.web.PostMultipart(ctx, path, []web.Part{web.FileData(apiFile, name, data)},
		web.Header("X-CSRFToken", y.token), web.Timeout(upgradeDown))
	if err != nil {
		return err
	}

	return y.accepted(response)
}

// accepted checks the answer of an upload.
func (*yealinkAPI) accepted(response *web.Response) error {
	answer, err := decodeAnswer(response)
	if err != nil {
		return err
	}

	if answer.Ret != apiOK {
		return fmt.Errorf("%w: the phone refused the file: %s", errAnswer, strings.TrimSpace(string(answer.Error)))
	}

	return nil
}

// sendChunks sends image as the upgrade page does with a phone that asks for chunks: a start that names its
// size and gets an upload id and the chunk size, each chunk with its offset, and a finish.
func (y *yealinkAPI) sendChunks(ctx context.Context, image []byte) error {
	phase := func(fields ...string) []web.Option {
		return []web.Option{
			web.Query(
				web.Values(append([]string{"uType", chunkPart}, fields...)...),
			),
			web.Header("X-CSRFToken", y.token),
		}
	}

	var started struct {
		UID  string `json:"uid"`
		Size int    `json:"chunk_size"`
	}

	response, err := y.web.PostJSON(ctx, apiUpgrade, []byte("{}"),
		phase("phase", "start", "mime_type", "", "size", strconv.Itoa(len(image)))...)
	if err != nil {
		return err
	}

	answer, err := decodeAnswer(response)
	if err == nil && (answer.Ret != apiOK || json.Unmarshal(answer.Data, &started) != nil || started.Size <= 0) {
		err = fmt.Errorf(
			"%w: the phone refused a chunked upload: %s",
			errAnswer,
			strings.TrimSpace(string(answer.Error)),
		)
	}

	if err != nil {
		return err
	}

	for offset := 0; offset < len(image); offset += started.Size {
		chunk := image[offset:min(offset+started.Size, len(image))]

		response, err = y.web.PostMultipart(ctx, apiUpgrade, []web.Part{web.FileData(chunkPart, "blob", chunk)},
			phase("phase", "upload", "uid", started.UID, "start_offset", strconv.Itoa(offset))...)
		if err == nil {
			err = y.accepted(response)
		}

		if err != nil {
			return fmt.Errorf("chunk at %d of %d bytes: %w", offset, len(image), err)
		}
	}

	response, err = y.web.PostJSON(ctx, apiUpgrade, []byte("{}"),
		append(phase("phase", "finish", "uid", started.UID), web.Timeout(upgradeDown))...)
	if err != nil {
		return err
	}

	return y.accepted(response)
}

// apiForm is the body and the data of readconfig and writeconfig.
type apiForm struct {
	FormData map[string]string `json:"formData"` //nolint:tagliatelle // The phone's names.
}

func (y *yealinkAPI) dns(ctx context.Context) (*dnsSetting, error) {
	var form apiForm

	err := y.call(ctx, apiPageNet, apiRead, map[string][]string{
		"formData": {yealinkWanType, yealinkStaticDNS, yealinkPrimaryDNS, yealinkSecondaryDNS},
	}, &form)
	if err != nil {
		return nil, err
	}

	return yealinkDNS(form.FormData)
}

func (y *yealinkAPI) setDNS(ctx context.Context, setting *dnsSetting) error {
	err := y.call(ctx, apiPageNet, apiWrite, apiForm{FormData: yealinkDNSValues(setting)}, nil)
	if err != nil || !y.cached {
		return err
	}

	return y.call(ctx, apiPageNet, apiApply, nil, nil)
}

func (y *yealinkAPI) backup(ctx context.Context) ([]byte, error) {
	query := web.Values("action", "export", "p", apiPageCfg)

	response, err := y.web.Post(ctx, apiConfig, web.Values("csrfmiddlewaretoken", y.token), web.Query(query),
		web.Header("X-CSRFToken", y.token))
	if err != nil {
		return nil, err
	}

	if response.Status != http.StatusOK || isPage(response.Body) ||
		bytes.HasPrefix(bytes.TrimSpace(response.Body), []byte("{")) {
		return nil, fmt.Errorf("%w: HTTP %d instead of config.bin", errAnswer, response.Status)
	}

	return response.Body, nil
}

func (y *yealinkAPI) restore(ctx context.Context, data []byte) error {
	response, err := y.web.PostMultipart(ctx, apiConfig+"?action=import",
		[]web.Part{web.FileData(apiFile, "config.bin", data)}, web.Header("X-CSRFToken", y.token))
	if err != nil {
		return err
	}

	// The phone may restart before answering in JSON, which the wait that follows tells; a failed answer
	// is a file it cannot decrypt.
	answer, err := decodeAnswer(response)
	if err != nil && !response.Success() {
		return err
	}

	if err == nil && answer.Ret != apiOK {
		return fmt.Errorf("%w: the phone refused the configuration: %s", errAnswer,
			strings.TrimSpace(string(answer.Error)))
	}

	y.gone = true

	return nil
}

func (y *yealinkAPI) traits() traits {
	return traits{
		port: apiPort, servers: yealinkServers,
		dnsReboot: !y.cached,
	}
}
