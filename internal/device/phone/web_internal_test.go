package phone

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"maps"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/config"
	"github.com/inode64/netbrida/internal/device/uniform"
	"github.com/inode64/netbrida/internal/secret"
)

const (
	webPassword = "Secret123"
	// webUser is the user the rig logs in with.
	webUser  = "admin"
	webToken = "c0ffee4242"
	webSID   = "5086b19bdfc"
	keyBits  = 2048
	// newFirmware is the version the fakes run after an image is installed.
	newFirmware = "9.9.9.9"
	// Addresses of the documentation network the fakes and the tests use.
	gatewayIP  = "192.0.2.1"
	firstDNS   = "192.0.2.53"
	secondDNS  = "192.0.2.54"
	thirdDNS   = "192.0.2.55"
	handDNS    = "192.0.2.9"
	csrfHeader = "X-Csrftoken"
	// testChunk is the chunk size the fake T4xU asks for.
	testChunk = 1 << 20
	uploadID  = "u1"
	// reason names why the fake T4xU refuses a call.
	reason = "msg"
	// apiFailed is the ret of a refused API call.
	apiFailed = "failed"
)

// errBroken reports test data the fakes cannot read.
var errBroken = errors.New("broken test data")

// testKey is the key pair of a fake web, which decrypts what the functions encrypt for the phone.
func testKey(t *testing.T) *rsa.PrivateKey {
	t.Helper()

	key, err := rsa.GenerateKey(rand.Reader, keyBits)
	if err != nil {
		t.Fatal(err)
	}

	return key
}

// decryptRSA undoes encryptRSA with the private key, checking the padding of PKCS #1 v1.5 by hand.
func decryptRSA(key *rsa.PrivateKey, sealed string) (string, error) {
	value, parsed := new(big.Int).SetString(sealed, hexBase)
	if !parsed {
		return "", fmt.Errorf("%w: %q is not hexadecimal", errBroken, sealed)
	}

	block := new(big.Int).Exp(value, key.D, key.N).FillBytes(make([]byte, key.Size()))
	if block[0] != 0 || block[1] != 2 {
		return "", fmt.Errorf("%w: block starts % x", errBroken, block[:2])
	}

	end := bytes.IndexByte(block[2:], 0)

	const leastPadding = 8
	if end < leastPadding {
		return "", fmt.Errorf("%w: padding of %d bytes", errBroken, end)
	}

	return string(block[2+end+1:]), nil
}

func TestEncryptRSA(t *testing.T) {
	t.Parallel()

	key := testKey(t)
	exponent := fmt.Sprintf("%x", key.E)

	for _, text := range []string{"", "a", webPassword, strings.Repeat("x", key.Size()-11)} {
		sealed, err := encryptRSA(key.N.Text(hexBase), exponent, []byte(text))
		if err != nil {
			t.Fatalf("encryptRSA(%q): %v", text, err)
		}

		plain, err := decryptRSA(key, sealed)
		if err != nil || plain != text {
			t.Errorf("decrypted %q, %v; want %q", plain, err, text)
		}
	}

	_, err := encryptRSA(key.N.Text(hexBase), exponent, make([]byte, key.Size()-10))
	if !errors.Is(err, errAnswer) {
		t.Errorf("a text too long for the key: %v; want %v", err, errAnswer)
	}

	_, err = encryptRSA("", exponent, nil)
	if !errors.Is(err, errKey) {
		t.Errorf("no key: %v; want %v", err, errKey)
	}
}

// decryptAES undoes encryptAES and its zero padding.
func decryptAES(keyHex, ivHex, sealed string) (string, error) {
	key, err := hex.DecodeString(keyHex)
	if err != nil {
		return "", fmt.Errorf("key: %w", err)
	}

	vector, err := hex.DecodeString(ivHex)
	if err != nil {
		return "", fmt.Errorf("iv: %w", err)
	}

	data, err := base64.StdEncoding.DecodeString(sealed)
	if err != nil {
		return "", fmt.Errorf("text: %w", err)
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return "", fmt.Errorf("cipher: %w", err)
	}

	if len(data)%aes.BlockSize != 0 || len(vector) != aes.BlockSize {
		return "", fmt.Errorf("%w: %d bytes of text and %d of iv", errBroken, len(data), len(vector))
	}

	cipher.NewCBCDecrypter(block, vector).CryptBlocks(data, data)

	return string(bytes.TrimRight(data, "\x00")), nil
}

func TestEncryptAES(t *testing.T) {
	t.Parallel()

	const key, vector = "000102030405060708090a0b0c0d0e0f", "0f0e0d0c0b0a09080706050403020100"

	for _, text := range []string{"0.5;" + webSID + ";" + webPassword, strings.Repeat("y", aes.BlockSize)} {
		sealed, err := encryptAES(key, vector, []byte(text))
		if err != nil {
			t.Fatal(err)
		}

		plain, err := decryptAES(key, vector, sealed)
		if err != nil || plain != text {
			t.Errorf("decrypted %q, %v; want %q", plain, err, text)
		}
	}

	_, err := encryptAES(key, "0f0e", nil)
	if !errors.Is(err, errVector) {
		t.Errorf("a short iv: %v; want %v", err, errVector)
	}
}

func TestRandomFraction(t *testing.T) {
	t.Parallel()

	for range 20 {
		value, err := randomFraction()
		if err != nil || !strings.HasPrefix(value, "0.") || len(value) < 3 || strings.Contains(value, ";") {
			t.Fatalf("randomFraction() = %q, %v", value, err)
		}
	}
}

func TestParseServers(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		value string
		want  []string
		dhcp  bool
		fails bool
	}{
		{value: firstDNS, want: []string{firstDNS}, dhcp: true, fails: false},
		{value: " " + firstDNS + " , " + secondDNS, want: []string{firstDNS, secondDNS}, dhcp: true, fails: false},
		{value: "dhcp", want: nil, dhcp: true, fails: false},
		{value: "DHCP", want: nil, dhcp: false, fails: true},
		{value: firstDNS + "," + secondDNS + "," + thirdDNS, want: nil, dhcp: true, fails: true},
		{value: firstDNS + "," + firstDNS, want: nil, dhcp: true, fails: true},
		{value: "2001:db8::53", want: nil, dhcp: true, fails: true},
		{value: "0.0.0.0", want: nil, dhcp: true, fails: true},
		{value: "", want: nil, dhcp: true, fails: true},
		{value: "dns.example", want: nil, dhcp: true, fails: true},
	} {
		servers, err := parseServers(test.value)
		if err == nil {
			err = accepts(test.dhcp, yealinkServers, servers)
		}

		if test.fails != (err != nil) || !test.fails && !slices.Equal(servers, test.want) {
			t.Errorf("parseServers(%q, %v) = %q, %v", test.value, test.dhcp, servers, err)
		}

		if err != nil && !errors.Is(err, action.ErrArguments) {
			t.Errorf("parseServers(%q): %v; want %v", test.value, err, action.ErrArguments)
		}
	}
}

func TestYealinkDNS(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		values  map[string]string
		setting dnsSetting
	}{
		{
			values:  map[string]string{yealinkWanType: "0", yealinkStaticDNS: "0", yealinkPrimaryDNS: handDNS},
			setting: dnsSetting{servers: nil, dhcp: true},
		},
		{
			values:  map[string]string{yealinkWanType: "0", yealinkStaticDNS: "1", yealinkPrimaryDNS: handDNS},
			setting: dnsSetting{servers: []string{handDNS}, dhcp: true},
		},
		{
			values:  map[string]string{yealinkWanType: "2", yealinkPrimaryDNS: handDNS, yealinkSecondaryDNS: firstDNS},
			setting: dnsSetting{servers: []string{handDNS, firstDNS}, dhcp: false},
		},
	} {
		got, err := yealinkDNS(test.values)
		if err != nil {
			t.Fatal(err)
		}

		if got.dhcp != test.setting.dhcp || !slices.Equal(got.servers, test.setting.servers) {
			t.Errorf("yealinkDNS(%v) = %+v; want %+v", test.values, *got, test.setting)
		}

		written := yealinkDNSValues(got)

		again, err := yealinkDNS(merge(test.values, written))
		if err != nil || !slices.Equal(again.servers, got.servers) {
			t.Errorf("written back %v reads %+v, %v", written, again, err)
		}
	}

	if got := yealinkDNSValues(&dnsSetting{servers: nil, dhcp: true}); got[yealinkStaticDNS] != disabled ||
		got[yealinkPrimaryDNS] != "" {
		t.Errorf("going back to DHCP writes %v", got)
	}
}

func merge(base, changes map[string]string) map[string]string {
	merged := maps.Clone(base)
	maps.Copy(merged, changes)

	return merged
}

// rig runs the web functions on a fake phone and records the waits for a restart.
type rig struct {
	t      *testing.T
	server *httptest.Server
	// masker is the one of the last run.
	masker  *secret.Masker
	family  string
	backups string
	ports   []string
	mu      sync.Mutex
}

func newRig(t *testing.T, family string, handler http.Handler, secure bool) *rig {
	t.Helper()

	server := httptest.NewUnstartedServer(handler)
	// The servlet probe asks the HTTPS fake over HTTP first, which its log would report.
	server.Config.ErrorLog = log.New(io.Discard, "", 0)

	if secure {
		server.StartTLS()
	} else {
		server.Start()
	}

	t.Cleanup(server.Close)

	return &rig{
		t: t, server: server, masker: nil, family: family, backups: t.TempDir(), ports: nil, mu: sync.Mutex{},
	}
}

func (r *rig) bounce(_ context.Context, _ *action.Request, port string, _, _ time.Duration) error {
	r.mu.Lock()
	defer r.mu.Unlock()

	r.ports = append(r.ports, port)

	return nil
}

// run runs function name with args and returns its output.
func (r *rig) run(name string, args map[string]any) (string, error) {
	r.t.Helper()

	return r.runWith("    password: "+webPassword+"\n", name, args)
}

// runWith runs function name on a phone whose entry adds settings, YAML indented by four spaces.
func (r *rig) runWith(settings, name string, args map[string]any) (string, error) {
	r.t.Helper()

	return r.runIn(r.t.Context(), settings, name, args)
}

// runIn is runWith until ctx ends.
func (r *rig) runIn(ctx context.Context, settings, name string, args map[string]any) (string, error) {
	r.t.Helper()

	cfg, err := config.Parse([]byte("global:\n  user: admin\n  password: Switches1\n  backups: " + r.backups +
		"\ndevices:\n  phone1:\n    address: " + r.server.Listener.Addr().String() + "\n    type: phone\n" +
		"    family: " + r.family + "\n    tls:\n      skip_verify: true\n" + settings))
	if err != nil {
		r.t.Fatal(err)
	}

	values := action.NewArgs()
	for key, value := range args {
		values.Set(key, value)
	}

	var out bytes.Buffer

	r.masker = secret.NewMasker(&out)
	req := action.NewRequest(cfg, "phone1", cfg.Devices["phone1"], values, r.masker)
	req.Family = r.family
	tested := &phones{options: nil, open: openWeb, bounce: r.bounce}

	for _, spec := range tested.specs() {
		if spec.Name == name {
			err = spec.Run(ctx, req)

			return out.String(), err
		}
	}

	r.t.Fatalf("no function %s", name)

	return "", nil
}

// waits returns the ports the functions waited on for a restart.
func (r *rig) waits() []string {
	r.mu.Lock()
	defer r.mu.Unlock()

	return slices.Clone(r.ports)
}

// saved is the one file backup saved, by the extension of its name.
func (r *rig) saved(suffix string) string {
	r.t.Helper()

	files, err := filepath.Glob(filepath.Join(r.backups, "phone1-*"+suffix))
	if err != nil || len(files) != 1 {
		r.t.Fatalf("backups %v, %v", files, err)
	}

	return files[0]
}

// image writes a firmware file called name, with data or a few bytes, and returns its path.
func image(t *testing.T, name string, data ...byte) string {
	t.Helper()

	path := filepath.Join(t.TempDir(), name)

	if len(data) == 0 {
		data = []byte("firmware image")
	}

	err := os.WriteFile(path, data, 0o600)
	if err != nil {
		t.Fatal(err)
	}

	return path
}

// upload reads the file sent in field.
func upload(request *http.Request, field string) []byte {
	file, _, err := request.FormFile(field)
	if err != nil {
		return nil
	}

	defer file.Close() //nolint:errcheck // Read only.

	data, err := io.ReadAll(file)
	if err != nil {
		return nil
	}

	return data
}

// write sends text; a failed write fails the client.
func write(writer io.Writer, text string) {
	_, _ = io.WriteString(writer, text) //nolint:errcheck // The client fails on a cut answer.
}

// apiPhone is the web of a Yealink T4xU: JSON under /api, the password encrypted with its key.
type apiPhone struct {
	key      *rsa.PrivateKey
	network  map[string]string
	firmware string
	image    []byte
	restored []byte
	mu       sync.Mutex
	logins   int
	logouts  int
	reboots  int
	expected int
	chunks   int
	logged   bool
	talking  bool
	applied  bool
	// whole makes the phone say it takes firmware in one piece.
	whole bool
}

func newAPIPhone(t *testing.T) *apiPhone {
	t.Helper()

	return &apiPhone{
		key: testKey(t), network: map[string]string{
			yealinkWanType: "0", yealinkStaticDNS: "0", yealinkPrimaryDNS: "", yealinkSecondaryDNS: "",
		},
		firmware: "108.86.0.90", image: nil, restored: nil, mu: sync.Mutex{}, logins: 0, logouts: 0, reboots: 0,
		expected: 0, chunks: 0, logged: false, talking: false, applied: false, whole: false,
	}
}

func answerJSON(writer http.ResponseWriter, value map[string]any) {
	data, err := json.Marshal(value)
	if err != nil {
		http.Error(writer, err.Error(), http.StatusInternalServerError)

		return
	}

	writer.Header().Set("Content-Type", "application/json")
	write(writer, string(data))
}

func answerOK(writer http.ResponseWriter, data any) {
	answerJSON(writer, map[string]any{"ret": apiOK, "data": data})
}

func answerFailed(writer http.ResponseWriter, reason map[string]any) {
	answerJSON(writer, map[string]any{"ret": apiFailed, "data": false, "error": reason})
}

func (f *apiPhone) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()

	switch request.URL.Path {
	case apiLogin:
		f.login(writer, request)

		return
	case apiInfo:
		f.info(writer, request)

		return
	}

	// Uploads carry the token in the header alone, and the export in the form alone.
	if !f.logged || request.Header.Get(csrfHeader) != webToken && request.FormValue("csrfmiddlewaretoken") != webToken {
		http.Error(writer, "forbidden", http.StatusForbidden)

		return
	}

	f.serve(writer, request)
}

func (f *apiPhone) login(writer http.ResponseWriter, request *http.Request) {
	sealed, encrypted := strings.CutPrefix(request.FormValue("pwd"), apiEncrypt)
	password, err := decryptRSA(f.key, sealed)

	if err != nil || !encrypted || password != webPassword || request.FormValue("username") != webUser {
		answerFailed(writer, map[string]any{reason: "wrong password"})

		return
	}

	f.logged = true
	f.logins++

	answerOK(writer, true)
}

// info answers the info call, which tells the key without a session.
func (f *apiPhone) info(writer http.ResponseWriter, request *http.Request) {
	var body struct {
		IDs []string `json:"idlist"`
	}

	_ = json.NewDecoder(request.Body).Decode(&body) //nolint:errcheck // An empty list answers nothing.

	switch {
	case !f.logged:
		answerFailed(writer, map[string]any{
			"webStatus": "noauth", "rsaN": f.key.N.Text(hexBase), "rsaE": fmt.Sprintf("%x", f.key.E),
		})
	case slices.Equal(body.IDs, []string{"wui"}):
		answerOK(writer, map[string]any{
			"wui.common.token": webToken, "wui.device.webbasever": "86.0", "wui.device.bDisableCacheConfig": false,
			"wui.common.bUpgradeUseChunk": !f.whole,
		})
	case request.Header.Get(csrfHeader) != webToken || request.URL.Query().Get("p") != apiPageStat:
		http.Error(writer, "forbidden", http.StatusForbidden)
	default:
		answerOK(writer, map[string]any{
			"system.devname": "T46U", "system.version.firmware": f.firmware, "system.powerontime": "93784",
			"network.common.mac": "00:00:5E:00:53:01", "network.ipv4.addr": "192.0.2.81",
			"network.ipv4.mask": "255.255.255.0", "network.ipv4.gateway": gatewayIP,
			"network.ipv4.dns1": gatewayIP, "network.ipv4.dns2": "",
			"account.info": []map[string]string{
				{"id": "1", "type": "sip", "status": "2", "userName": "101", "sipServer": gatewayIP},
				{"id": "2", "type": "sip", "status": "0", "userName": "", "sipServer": ""},
			},
			"wui.device.bTalking": f.talking,
		})
	}
}

func (f *apiPhone) serve(writer http.ResponseWriter, request *http.Request) {
	switch request.URL.Path {
	case apiRead:
		answerOK(writer, map[string]any{"formData": f.network})
	case apiWrite:
		var body apiForm

		_ = json.NewDecoder(request.Body).Decode(&body) //nolint:errcheck // An empty form changes nothing.
		maps.Copy(f.network, body.FormData)

		f.applied = false

		answerOK(writer, nil)
	case apiApply:
		f.applied = true

		answerOK(writer, nil)
	case apiReboot:
		f.reboots++
		f.logged = false

		answerOK(writer, nil)
	case apiPrepare:
		answerOK(writer, apiOK)
	case apiUpgrade:
		f.upgrade(writer, request)
	case apiConfig:
		f.config(writer, request)
	case apiLogout:
		f.logged = false
		f.logouts++

		answerOK(writer, nil)
	default:
		http.NotFound(writer, request)
	}
}

// upgrade takes an image in one piece or, as the upgrade page sends it when the phone asks for it, in chunks.
func (f *apiPhone) upgrade(writer http.ResponseWriter, request *http.Request) {
	query := request.URL.Query()
	if query.Get("uType") != chunkPart {
		f.image = upload(request, apiFile)
		f.firmware, f.logged = newFirmware, false

		answerOK(writer, nil)

		return
	}

	switch query.Get("phase") {
	case "start":
		size, err := strconv.Atoi(query.Get("size"))
		if err != nil {
			answerFailed(writer, map[string]any{reason: "size"})

			return
		}

		f.expected, f.image = size, nil

		answerOK(writer, map[string]any{"uid": uploadID, "chunk_size": testChunk})
	case "upload":
		if query.Get("uid") != uploadID || query.Get("start_offset") != strconv.Itoa(len(f.image)) {
			answerFailed(writer, map[string]any{reason: "error_refuse_chunk"})

			return
		}

		f.image = append(f.image, upload(request, chunkPart)...)
		f.chunks++

		answerOK(writer, nil)
	case "finish":
		if query.Get("uid") != uploadID || len(f.image) != f.expected {
			answerFailed(writer, map[string]any{reason: "size"})

			return
		}

		f.firmware, f.logged = newFirmware, false

		answerOK(writer, nil)
	default:
		http.NotFound(writer, request)
	}
}

func (f *apiPhone) config(writer http.ResponseWriter, request *http.Request) {
	if request.URL.Query().Get("action") != "import" {
		write(writer, "\x00config.bin of T46U")

		return
	}

	f.restored = upload(request, apiFile)
	f.logged = false

	answerOK(writer, nil)
}

func TestYealinkAPIStatus(t *testing.T) {
	t.Parallel()

	phone := newAPIPhone(t)
	tested := newRig(t, Yealink, phone, true)

	output, err := tested.run("status", nil)
	if err != nil {
		t.Fatal(err)
	}

	want := "model: Yealink T46U\nfirmware: 108.86.0.90\nuptime: " + uniform.Duration(93784) +
		"\nmac: 00:00:5E:00:53:01\naddress: 192.0.2.81\nmask: 255.255.255.0\ngateway: 192.0.2.1\n" +
		"dns: 192.0.2.1\ncall: none\nLINE  USER  SERVER     STATE\n1     101   192.0.2.1  registered\n"
	if output != want {
		t.Errorf("status:\n%s\nwant:\n%s", output, want)
	}

	if phone.logins != 1 || phone.logouts != 1 {
		t.Errorf("%d logins and %d logouts; want one each", phone.logins, phone.logouts)
	}

	output, err = tested.run("dns", nil)
	if want := "address: DHCP; DNS servers: those of DHCP\nin use: 192.0.2.1\n"; err != nil || output != want {
		t.Errorf("dns = %q, %v; want %q", output, err, want)
	}
}

func TestYealinkAPIDNS(t *testing.T) {
	t.Parallel()

	phone := newAPIPhone(t)
	tested := newRig(t, Yealink, phone, true)

	output, err := tested.run("dns", map[string]any{paramServers: firstDNS + "," + secondDNS})
	if err != nil {
		t.Fatal(err)
	}

	if !phone.applied || phone.network[yealinkStaticDNS] != enabled || phone.network[yealinkSecondaryDNS] != secondDNS {
		t.Errorf("network after dns: %v, applied %v", phone.network, phone.applied)
	}

	if want := "address: DHCP; DNS servers set by hand: " + firstDNS + ", " + secondDNS + "\n"; output != want {
		t.Errorf("dns = %q; want %q", output, want)
	}

	output, err = tested.run("dns", map[string]any{paramServers: dhcpServers})
	if err != nil || phone.network[yealinkStaticDNS] != disabled ||
		output != "address: DHCP; DNS servers: those of DHCP\n" {
		t.Errorf("dns dhcp = %q, %v; network %v", output, err, phone.network)
	}

	_, err = tested.run("dns", map[string]any{paramServers: firstDNS + "," + secondDNS + "," + thirdDNS})
	if !errors.Is(err, action.ErrArguments) {
		t.Errorf("three servers: %v; want %v", err, action.ErrArguments)
	}
}

func TestYealinkAPIBackupAndRestore(t *testing.T) {
	t.Parallel()

	phone := newAPIPhone(t)
	tested := newRig(t, Yealink, phone, true)

	output, err := tested.run("backup", nil)
	if err != nil || !strings.Contains(output, "configuration saved in "+tested.backups) {
		t.Fatalf("backup = %q, %v", output, err)
	}

	_, err = tested.run("restore", map[string]any{uniform.ParamFile: filepath.Base(tested.saved(".bin"))})
	if err != nil || string(phone.restored) != "\x00config.bin of T46U" {
		t.Errorf("restore: %v; the phone got %q", err, phone.restored)
	}

	if want := []string{apiPort}; !slices.Equal(tested.waits(), want) {
		t.Errorf("waited on %v; want %v", tested.waits(), want)
	}
}

func TestYealinkAPIFirmwareAndReboot(t *testing.T) {
	t.Parallel()

	phone := newAPIPhone(t)
	tested := newRig(t, Yealink, phone, true)

	_, err := tested.run("firmware", map[string]any{paramImage: image(t, "T46U-108.86.0.95.bin")})
	if !errors.Is(err, action.ErrArguments) {
		t.Errorf("firmware with a .bin: %v; want %v", err, action.ErrArguments)
	}

	output, err := tested.run("firmware", map[string]any{paramImage: image(t, "T46U-108.86.0.95.rom")})
	if err != nil || string(phone.image) != "firmware image" ||
		!strings.Contains(output, "firmware 108.86.0.90 -> "+newFirmware) {
		t.Errorf("firmware = %q, %v", output, err)
	}

	phone.talking = true

	_, err = tested.run("reboot", nil)
	if !errors.Is(err, errBusy) || phone.reboots != 0 {
		t.Errorf("reboot in a call: %v after %d reboots; want %v", err, phone.reboots, errBusy)
	}

	phone.talking = false

	_, err = tested.run("reboot", nil)
	if err != nil || phone.reboots != 1 {
		t.Errorf("reboot: %v after %d reboots", err, phone.reboots)
	}

	if want := []string{apiPort, apiPort}; !slices.Equal(tested.waits(), want) {
		t.Errorf("waited on %v; want %v (firmware, reboot)", tested.waits(), want)
	}

	if phone.logged {
		t.Error("a session was left open")
	}
}

func TestYealinkAPIChunkedFirmware(t *testing.T) {
	t.Parallel()

	large := make([]byte, chunkMinimum+12345)
	_, _ = rand.Read(large) //nolint:errcheck // It never fails.

	for _, whole := range []bool{false, true} {
		phone := newAPIPhone(t)
		phone.whole = whole
		tested := newRig(t, Yealink, phone, true)

		_, err := tested.run("firmware", map[string]any{paramImage: image(t, "T46U-108.86.0.95.rom", large...)})
		if err != nil || !bytes.Equal(phone.image, large) {
			t.Fatalf("firmware of %d bytes (whole %v): %v; the phone got %d bytes", len(large), whole, err,
				len(phone.image))
		}

		if want := map[bool]int{false: 3, true: 0}[whole]; phone.chunks != want {
			t.Errorf("%d chunks (whole %v); want %d", phone.chunks, whole, want)
		}
	}
}

func TestYealinkAPIRefusedLogin(t *testing.T) {
	t.Parallel()

	phone := newAPIPhone(t)
	tested := newRig(t, Yealink, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path == apiLogin {
			answerFailed(writer, map[string]any{reason: "locked"})

			return
		}

		phone.ServeHTTP(writer, request)
	}), true)

	_, err := tested.run("check", nil)
	if !errors.Is(err, errLogin) {
		t.Errorf("check with a refused password: %v; want %v", err, errLogin)
	}
}

// servletPhone is the servlet web of a Yealink T2xG over HTTP.
type servletPhone struct {
	key      *rsa.PrivateKey
	network  map[string]string
	written  map[string]string
	firmware string
	// prepared is the answer to beforeupgrade.
	prepared string
	image    []byte
	restored []byte
	limits   []string
	mu       sync.Mutex
	reboots  int
	logged   bool
	talking  bool
	// rsaOnly serves as firmware 69.86: the login form sets no session, the login takes the password
	// encrypted with RSA alone and sets it, the status page has no g_mac and the upload limits come alone.
	rsaOnly bool
}

func newServletPhone(t *testing.T) *servletPhone {
	t.Helper()

	return &servletPhone{
		key: testKey(t), network: map[string]string{
			yealinkWanType: "0", yealinkStaticDNS: "0", yealinkPrimaryDNS: "", yealinkSecondaryDNS: "",
		},
		written: map[string]string{}, firmware: "69.84.0.15", prepared: servletReady, image: nil, restored: nil,
		limits: nil, mu: sync.Mutex{}, reboots: 0, logged: false, talking: false, rsaOnly: false,
	}
}

// result answers as the servlet does, the JSON in an element of the page.
func result(writer http.ResponseWriter, value string) {
	write(writer, `<html><body><div id="_RES_INFO_" style="display:none">`+value+`</div></body></html>`)
}

func (f *servletPhone) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()

	query := request.URL.Query()
	call := query.Get("m") + "/" + query.Get("p") + "/" + query.Get("q")

	switch {
	case call == "mod_listener/login/loginForm":
		if !f.rsaOnly {
			writer.Header().Add("Set-Cookie", servletSession+"="+webSID+"; Path=/")
		}

		write(writer, `<script>var g_rsa_n = "`+f.key.N.Text(hexBase)+`";`+"\n"+
			`var g_rsa_e = "`+fmt.Sprintf("%x", f.key.E)+`";</script>`)
	case call == "mod_listener/login/login":
		f.login(writer, request)
	case !f.logged:
		write(writer, `<html>login</html>`)
	case call == "mod_listener/login/logout":
		f.logged = false
	case call == "mod_webd/talking/":
		talking := disabled
		if f.talking {
			talking = enabled
		}

		result(writer, `{"talking":"`+talking+`"}`)
	case query.Get("m") == "mod_data" && query.Get("q") == "load":
		f.page(writer, query.Get("p"))
	case call == "mod_data//checkAging":
	default:
		f.post(writer, request, call)
	}
}

func (f *servletPhone) login(writer http.ResponseWriter, request *http.Request) {
	if f.rsaOnly {
		password, err := decryptRSA(f.key, request.FormValue("pwd"))
		if err != nil || password != webPassword || request.FormValue("username") != webUser ||
			request.FormValue("rsakey") != "" {
			result(writer, `{"authstatus":"error"}`)

			return
		}

		f.logged = true

		writer.Header().Add("Set-Cookie", servletSession+"="+webSID+"; Path=/")
		result(writer, `{"authstatus":"done"}`)

		return
	}

	key, keyErr := decryptRSA(f.key, request.FormValue("rsakey"))
	vector, ivErr := decryptRSA(f.key, request.FormValue("rsaiv"))
	plain, err := decryptAES(key, vector, request.FormValue("pwd"))

	fields := strings.Split(plain, ";")
	if keyErr != nil || ivErr != nil || err != nil || len(fields) != 3 || !strings.HasPrefix(fields[0], "0.") ||
		fields[1] != webSID || fields[2] != webPassword || request.FormValue("username") != webUser {
		result(writer, `{"authstatus":"error"}`)

		return
	}

	f.logged = true

	result(writer, `{"authstatus":"done"}`)
}

func (f *servletPhone) page(writer http.ResponseWriter, name string) {
	parts := []string{`<script>var g_strToken = "` + webToken + `";</script>`}

	switch name {
	case servletStatus:
		mac := `var g_mac = "00005e005302";`
		if f.rsaOnly {
			mac = ""

			parts = append(parts, `<label id="tdMACAddress" dvalue="00:00:5E:00:53:02">00:00:5E:00:53:02</label>`)
		}

		parts = append(parts, `<script>`+mac+"\n"+`var g_phonetype = "T27G";`+"\n"+
			`g_dataAccStatus = g_json.ParseJSON("{\"Account1\":\"102@192.0.2.1:2\",\"Account2\":\"0\",`+
			`\"Account3\":\"103@192.0.2.1:3\"}");</script>`,
			`<td id="PhoneFirmware">`+f.firmware+`</td><td id="tdWANIP">192.0.2.75</td>`,
			`<td id="tdSubnetMask">255.255.255.0</td><td id="tdGateway">192.0.2.1</td>`,
			`<td id="tdPrimaryDNS">192.0.2.1</td><td id="tdSecondaryDNS"></td><td id="tdPowerOnTime">59</td>`)
	case servletNetwork:
		for _, field := range slices.Sorted(maps.Keys(f.network)) {
			parts = append(parts, `<input type="text" name="`+field+`" dvalue="`+f.network[field]+`" value="">`)
		}
	}

	write(writer, strings.Join(parts, "\n"))
}

// post answers the POSTs, which carry the token of the pages or, uploads, the size limit sealed with the key.
func (f *servletPhone) post(writer http.ResponseWriter, request *http.Request, call string) {
	limit := request.URL.Query().Get("maxlength")

	switch {
	case limit != "":
		plain, err := decryptRSA(f.key, limit)
		if err != nil {
			plain = err.Error()
		}

		f.limits = append(f.limits, plain)
	// The export of a real T2xG answers without the token.
	case request.FormValue("token") != webToken && call != "mod_configfile//exportconfigbin":
		http.Error(writer, "no token", http.StatusForbidden)

		return
	}

	switch call {
	case "mod_data/network/write":
		for _, field := range []string{yealinkStaticDNS, yealinkPrimaryDNS, yealinkSecondaryDNS} {
			if value, sent := request.Form[field]; sent {
				f.network[field], f.written[field] = value[0], value[0]
			}
		}
	case "mod_upgrade//reboot":
		f.reboots++
		f.logged = false

		// A real T27G answers the reboot so and restarts.
		http.NotFound(writer, request)
	case "mod_upgrade//beforeupgrade":
		// A real T27G answers in the element of the other calls.
		result(writer, f.prepared)
	case "mod_upgrade//upgrade":
		f.upgrade(writer, request)
	case "mod_configfile//exportconfigbin":
		write(writer, "\x01config.bin of T27G")
	case "mod_res/upload/":
		f.restored = upload(request, servletUpload)
		f.logged = false

		result(writer, `{"result":"true"}`)
	default:
		http.NotFound(writer, request)
	}
}

// upgrade takes the image and answers as 69.86 does or, as a real T27G with 69.84 does, closes the connection
// without an answer.
func (f *servletPhone) upgrade(writer http.ResponseWriter, request *http.Request) {
	f.image = upload(request, servletUpload)
	f.firmware, f.logged = newFirmware, false

	if f.rsaOnly {
		result(writer, `{"res":0}`)

		return
	}

	conn, _, err := http.NewResponseController(writer).Hijack()
	if err == nil {
		_ = conn.Close() //nolint:errcheck // Closing is the answer.
	}
}

func TestYealinkServletStatusAndDNS(t *testing.T) {
	t.Parallel()

	phone := newServletPhone(t)
	tested := newRig(t, Yealink, phone, false)

	output, err := tested.run("status", nil)
	if err != nil {
		t.Fatal(err)
	}

	want := "model: Yealink T27G\nfirmware: 69.84.0.15\nuptime: 00:00:59\nmac: 00:00:5E:00:53:02\n" +
		"address: 192.0.2.75\nmask: 255.255.255.0\ngateway: 192.0.2.1\ndns: 192.0.2.1\ncall: none\n" +
		"LINE  USER  SERVER     STATE\n1     102   192.0.2.1  registered\n3     103   192.0.2.1  register failed\n"
	if output != want {
		t.Errorf("status:\n%s\nwant:\n%s", output, want)
	}

	output, err = tested.run("dns", map[string]any{paramServers: firstDNS})
	if err != nil || !strings.HasSuffix(output, "applies it at its next start: reboot it to use it now\n") {
		t.Fatalf("dns = %q, %v", output, err)
	}

	// The page sends only what changed.
	if wantWritten := map[string]string{yealinkStaticDNS: enabled, yealinkPrimaryDNS: firstDNS}; !maps.Equal(
		phone.written, wantWritten,
	) {
		t.Errorf("written %v; want %v", phone.written, wantWritten)
	}

	phone.talking = true

	_, err = tested.run("dns", map[string]any{paramServers: dhcpServers})
	if !errors.Is(err, errBusy) || phone.network[yealinkStaticDNS] != enabled {
		t.Errorf("dns change in a call: %v; want %v", err, errBusy)
	}

	if phone.logged {
		t.Error("a session was left open")
	}
}

// Firmware 69.84 serves the servlet web over HTTP, and 69.86 over HTTPS only, with the password and the upload
// limits encrypted with RSA alone.
func TestYealinkServletChanges(t *testing.T) {
	t.Parallel()

	for secure, port := range map[bool]string{false: servletPort, true: servletTLSPort} {
		checkServletChanges(t, secure, port)
	}
}

// checkServletChanges runs the functions that change a T2xG served over HTTPS when secure, which waits for
// the phone on port.
func checkServletChanges(t *testing.T, secure bool, port string) {
	t.Helper()

	phone := newServletPhone(t)
	phone.rsaOnly = secure
	tested := newRig(t, Yealink, phone, secure)

	_, err := tested.run("backup", nil)
	if err != nil {
		t.Fatal(err)
	}

	_, err = tested.run("restore", map[string]any{uniform.ParamFile: tested.saved(".bin")})
	if err != nil || string(phone.restored) != "\x01config.bin of T27G" {
		t.Errorf("restore (HTTPS %v): %v; the phone got %q", secure, err, phone.restored)
	}

	output, err := tested.run("firmware", map[string]any{paramImage: image(t, "T27G-69.84.0.30.rom")})
	if err != nil || !strings.Contains(output, "firmware 69.84.0.15 -> "+newFirmware) {
		t.Errorf("firmware (HTTPS %v) = %q, %v", secure, output, err)
	}

	want := []string{webSID + ";" + servletConfMax, webSID + ";" + servletImageMax}
	if secure {
		want = []string{servletConfMax, servletImageMax}
	}

	if !slices.Equal(phone.limits, want) {
		t.Errorf("upload limits (HTTPS %v) %q; want %q", secure, phone.limits, want)
	}

	_, err = tested.run("reboot", nil)
	if err != nil || phone.reboots != 1 {
		t.Errorf("reboot (HTTPS %v): %v after %d reboots", secure, err, phone.reboots)
	}

	if want := []string{port, port, port}; !slices.Equal(tested.waits(), want) {
		t.Errorf("waited (HTTPS %v) on %v; want %v", secure, tested.waits(), want)
	}
}

// Firmware 69.86 writes the MAC address only in the table of the status page.
func TestYealinkServletStatusOfRSAOnlyFirmware(t *testing.T) {
	t.Parallel()

	phone := newServletPhone(t)
	phone.rsaOnly = true
	tested := newRig(t, Yealink, phone, true)

	output, err := tested.run("status", nil)
	if err != nil || !strings.Contains(output, "\nmac: 00:00:5E:00:53:02\n") ||
		!strings.Contains(output, "1     102   192.0.2.1  registered\n") {
		t.Errorf("status = %q, %v", output, err)
	}
}

// A phone that does not answer beforeupgrade with its ready code gets no image.
func TestYealinkServletUpgradeNeedsAReadyPhone(t *testing.T) {
	t.Parallel()

	phone := newServletPhone(t)
	phone.prepared = "1"
	tested := newRig(t, Yealink, phone, false)

	_, err := tested.run("firmware", map[string]any{paramImage: image(t, "T27G-69.86.0.165.rom")})
	if !errors.Is(err, errAnswer) || phone.image != nil || len(tested.waits()) != 0 {
		t.Errorf("firmware on a phone not ready: %v, %d bytes sent, waited on %v; want %v and nothing sent", err,
			len(phone.image), tested.waits(), errAnswer)
	}
}

// gsTestCSRF is the session_token of the fake adapter with firmware 1.0.39.
const gsTestCSRF = "c425077cf272c9b5"

// grandstreamAdapter is the web of a Grandstream HT81x adapter: with firmware 1.0.3, or with 1.0.39 when
// recent, whose login takes the user and the password in base64, whose changes need the session's token and
// whose pages follow the adapter's language, Spanish here.
type grandstreamAdapter struct {
	values   map[string]string
	image    []byte
	restored []byte
	mu       sync.Mutex
	reboots  int
	offHook  bool
	recent   bool
	// meddle makes an update change a setting it was not sent.
	meddle bool
}

func newGrandstreamAdapter(recent bool) *grandstreamAdapter {
	values := map[string]string{gsIPMode: gsDHCP, "P64": "CET-1CEST", "P30": "1"}

	for _, octets := range slices.Concat(gsPreferred(), gsStatic()) {
		for _, name := range octets {
			values[name] = gsZero
		}
	}

	return &grandstreamAdapter{
		values: values, image: nil, restored: nil, mu: sync.Mutex{}, reboots: 0, offHook: false, recent: recent,
		meddle: false,
	}
}

func (f *grandstreamAdapter) ServeHTTP(writer http.ResponseWriter, request *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()

	if request.URL.Path == gsLogin {
		f.login(writer, request)

		return
	}

	cookie, err := request.Cookie(gsSession)
	if err != nil || cookie.Value != webSID {
		f.loginPage(writer)

		return
	}

	switch request.URL.Path {
	case gsStatus:
		f.status(writer)
	case gsBasic:
		f.basic(writer)
	case gsDownload:
		write(writer, "P2="+webPassword+"\nP8=0\n")
	default:
		f.change(writer, request)
	}
}

// change takes a change, which firmware 1.0.39 makes only with the session's token.
func (f *grandstreamAdapter) change(writer http.ResponseWriter, request *http.Request) {
	switch request.URL.Path {
	case gsUpdate:
		f.update(request)
	case gsReboot:
		// Firmware 1.0.39 posts the restart form with the token.
		if !f.recent || request.Method == http.MethodPost && request.FormValue(gsToken) == gsTestCSRF {
			f.reboots++
		}
	case gsFirmware:
		if f.tokenIn(request.URL.Query()) {
			f.image = upload(request, "firmware_file")
		}
	case gsConfig:
		if f.tokenIn(request.URL.Query()) {
			f.restored = upload(request, "cfg_file")
		}
	default:
		http.NotFound(writer, request)
	}
}

// tokenIn reports whether a change carries the token firmware 1.0.39 wants, or the firmware wants none.
func (f *grandstreamAdapter) tokenIn(values url.Values) bool {
	return !f.recent || values.Get(gsToken) == gsTestCSRF
}

// loginPage is the login form, which firmware 1.0.39 sends with an empty token, the user and a script that
// encodes the password.
func (f *grandstreamAdapter) loginPage(writer http.ResponseWriter) {
	if !f.recent {
		write(writer, `<form name="loginForm">`)

		return
	}

	write(writer, `<form action="dologin" method="post" name="loginForm" onsubmit="return checkForm()">`+
		`<input name="session_token" type=hidden value=""><input type=text name="username" value="admin">`+
		`<input name="P2" type=password id="input-password"><input type="submit" name="Login" value="Entrar">`+
		`<input name="gnkey" type=hidden value=0b82></form><script>function checkForm() {`+
		`var input_pwd = document.getElementById('input-password'); input_pwd.value = btoa(input_pwd.value);`+
		`return true; }</script>`)
}

func (f *grandstreamAdapter) login(writer http.ResponseWriter, request *http.Request) {
	password := webPassword
	if f.recent {
		password = base64.StdEncoding.EncodeToString([]byte(webPassword))
		_ = request.ParseForm() //nolint:errcheck // A broken form logs in nobody.

		if request.FormValue(gsUser) != webUser || !request.PostForm.Has(gsToken) {
			f.loginPage(writer)

			return
		}
	}

	if request.FormValue("P2") != password || request.FormValue("gnkey") != gsKey {
		write(writer, "Your login password was not recognized.")

		return
	}

	writer.Header().Add("Set-Cookie", gsSession+"="+webSID+"; path=/cgi-bin")
}

func (f *grandstreamAdapter) update(request *http.Request) {
	_ = request.ParseForm() //nolint:errcheck // A broken form changes nothing.

	if !f.tokenIn(request.PostForm) {
		return
	}

	for name, value := range request.PostForm {
		if gsPValue.MatchString(name) {
			f.values[name] = value[0]
		}
	}

	if f.meddle {
		f.values["P64"] = "UTC"
	}
}

func (f *grandstreamAdapter) status(writer http.ResponseWriter) {
	row := func(label, value string) string {
		return "<tr>\n<td align=right><b>" + label + ": </b></td>\n<td>&nbsp;\n  " + value + "\n  </td>\n</tr>\n"
	}

	port := func(name, hook, user, registration string) string {
		return "<tr><td>" + name + "</td>\n<td><b>" + hook + "</b></td>\n<td><b>" + user + "</b></td>\n<td><b>" +
			registration + "</b></td>\n</tr>\n"
	}

	others := "<script>if (model == \"HT814\") { document.write(\"<tr><td>FXS 3</td><td><b></b></td>" +
		"<td><b></b></td><td><b>Not Registered</b></td></tr>\"); }</script>"

	if f.recent {
		// Any hook state other than the idle ones counts as a call.
		hook := "Conectado"
		if f.offHook {
			hook = "Descolgado"
		}

		write(writer, row("Direcci&oacute;n MAC", "00:0B:82:00:53:03")+
			row("Direcci&oacute;n WAN IPv4", "192.0.2.199")+row("Direcci&oacute;n WAN IPv6", "")+
			row("Modelo", "HT812")+row("N&uacute;mero Serial", "")+
			row("Versi&oacute;n Hardware", "V1.3A\n &nbsp;&nbsp;&nbsp;Numero de parte --\n 9610005013A")+
			row("Versi&oacute;n Software", "Program --\n 1.0.39.4\n &nbsp;&nbsp;&nbsp;Bootloader --\n 1.0.39.1")+
			row("Tiempo de Sistema", "20:21:03 up 9 min")+
			row("Estado del cable de red", "WAN -- Down 10Mbps Half &nbsp;&nbsp; LAN -- Up 1000Mbps Full")+
			port("FXS 1", "Conectado", "103", "Registrado")+port("FXS 2", hook, "201", "No Registrado")+others)

		return
	}

	hook := "On Hook"
	if f.offHook {
		hook = "Off Hook"
	}

	write(writer, row("MAC Address", "00:0B:82:00:53:03")+row("WAN IP Address", "192.0.2.199")+
		row("Product Model", "HT812")+
		row("Software Version", "Program --\n 1.0.3.7\n &nbsp;&nbsp;&nbsp;Bootloader --\n 1.0.3.5")+
		row("System Up Time", "21:45:02 up 68 days")+
		port("FXS 1", "On Hook", "103", "Registered")+port("FXS 2", hook, "201", "Not Registered")+others)
}

func (f *grandstreamAdapter) basic(writer http.ResponseWriter) {
	parts := make([]string, 0, len(f.values)+3)

	if f.recent {
		parts = append(parts, `<input name="session_token" type=hidden value="`+gsTestCSRF+`">`)
	}

	for _, mode := range []string{gsDHCP, "1"} {
		checked := ""
		if f.values[gsIPMode] == mode {
			checked = " checked"
		}

		parts = append(parts, `<input type="radio" name="P8" value="`+mode+`"`+checked+`>`)
	}

	for _, name := range slices.Sorted(maps.Keys(f.values)) {
		if name != gsIPMode && name != "P30" {
			parts = append(parts, `<input type=text name="`+name+`" value="`+f.values[name]+`" size=3>`)
		}
	}

	parts = append(parts, `<select name="P30"><option value="0">a</option><option value="1" selected>b</option>`+
		`</select><input type="hidden" name="gnkey" value="0b82">`)

	write(writer, strings.Join(parts, "\n"))
}

// Firmware 1.0.3 writes its status page in English; 1.0.39 in the adapter's language.
func TestGrandstreamStatusAndDNS(t *testing.T) {
	t.Parallel()

	statuses := map[bool]string{
		false: "model: Grandstream HT812\nfirmware: 1.0.3.7\nuptime: 68 days\nmac: 00:0B:82:00:53:03\n" +
			"address: 192.0.2.199\ncall: none\nLINE   USER  SERVER  STATE\nFXS 1  103   -       registered, on hook\n" +
			"FXS 2  201   -       not registered, on hook\n",
		true: "model: Grandstream HT812\nfirmware: 1.0.39.4\nuptime: 9 min\nmac: 00:0B:82:00:53:03\n" +
			"address: 192.0.2.199\ncall: none\nLINE   USER  SERVER  STATE\nFXS 1  103   -       registrado, conectado\n" +
			"FXS 2  201   -       no registrado, conectado\n",
	}

	for recent, status := range statuses {
		checkGrandstreamStatusAndDNS(t, recent, status)
	}
}

// checkGrandstreamStatusAndDNS reads the status of an adapter, recent or not, and changes its DNS servers.
func checkGrandstreamStatusAndDNS(t *testing.T, recent bool, status string) {
	t.Helper()

	adapter := newGrandstreamAdapter(recent)
	tested := newRig(t, Grandstream, adapter, false)

	output, err := tested.run("status", nil)
	if err != nil {
		t.Fatal(err)
	}

	if output != status {
		t.Errorf("status (1.0.39 %v):\n%s\nwant:\n%s", recent, output, status)
	}

	output, err = tested.run("dns", map[string]any{paramServers: firstDNS + "," + secondDNS + "," + thirdDNS})
	if err != nil {
		t.Fatal(err)
	}

	if adapter.values["P92"] != "192" || adapter.values["P95"] != "53" || adapter.values["P5033"] != "55" ||
		adapter.values["P5034"] != gsZero || adapter.values["P21"] != gsZero {
		t.Errorf("values after dns (1.0.39 %v): %v", recent, adapter.values)
	}

	start := "address: DHCP; DNS servers set by hand: " + firstDNS + ", " + secondDNS + ", " + thirdDNS + "\n"
	if !strings.HasPrefix(output, start) {
		t.Errorf("dns (1.0.39 %v) = %q; want it to start with %q", recent, output, start)
	}

	adapter.meddle = true

	_, err = tested.run("dns", map[string]any{paramServers: dhcpServers})
	if !errors.Is(err, errOthers) || !strings.Contains(err.Error(), `P64: "CET-1CEST" -> "UTC"`) {
		t.Errorf("dns that moved another setting (1.0.39 %v): %v; want %v", recent, err, errOthers)
	}
}

func TestGrandstreamChanges(t *testing.T) {
	t.Parallel()

	for _, recent := range []bool{false, true} {
		checkGrandstreamChanges(t, recent)
	}

	tested := newRig(t, Panasonic, newGrandstreamAdapter(false), false)

	_, err := tested.run("status", nil)
	if !errors.Is(err, action.ErrUnsupported) {
		t.Errorf("status of a Panasonic: %v; want %v", err, action.ErrUnsupported)
	}
}

// checkGrandstreamChanges backs up, restores, upgrades and reboots an adapter, recent or not; it refuses the
// reboot of one in a call.
func checkGrandstreamChanges(t *testing.T, recent bool) {
	t.Helper()

	adapter := newGrandstreamAdapter(recent)
	tested := newRig(t, Grandstream, adapter, false)

	output, err := tested.run("backup", nil)
	if err != nil || strings.Contains(output, webPassword) {
		t.Fatalf("backup (1.0.39 %v) = %q, %v", recent, output, err)
	}

	_, err = tested.run("restore", map[string]any{uniform.ParamFile: filepath.Base(tested.saved(".cfg"))})
	if err != nil || !strings.HasPrefix(string(adapter.restored), "P2=") || adapter.reboots != 1 {
		t.Errorf("restore (1.0.39 %v): %v; the adapter got %q and rebooted %d times", recent, err, adapter.restored,
			adapter.reboots)
	}

	_, err = tested.run("firmware", map[string]any{paramImage: image(t, "ht81x.bin")})
	if !errors.Is(err, errUnchanged) || string(adapter.image) != "firmware image" {
		t.Errorf("firmware that kept its version (1.0.39 %v): %v; want %v", recent, err, errUnchanged)
	}

	// An error with the URL of an upload or with the login form shows neither the token nor the password.
	encoded := base64.StdEncoding.EncodeToString([]byte(webPassword))

	shown := tested.masker.Mask(gsFirmware + "?" + gsToken + "=" + gsTestCSRF + " P2=" + encoded)
	if recent && strings.Contains(shown, gsTestCSRF) || strings.Contains(shown, encoded) {
		t.Errorf("masked (1.0.39 %v): %q", recent, shown)
	}

	adapter.offHook = true

	_, err = tested.run("reboot", nil)
	if !errors.Is(err, errBusy) || adapter.reboots != 1 {
		t.Errorf("reboot off hook (1.0.39 %v): %v; want %v", recent, err, errBusy)
	}

	if want := []string{gsHTTP, gsHTTP}; !slices.Equal(tested.waits(), want) {
		t.Errorf("waited (1.0.39 %v) on %v; want %v", recent, tested.waits(), want)
	}
}

func TestGlobalPasswordNeverTried(t *testing.T) {
	t.Parallel()

	var asked sync.Map

	for _, family := range webFamilies() {
		tested := newRig(t, family, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			asked.Store(request.URL.String(), true)
			http.NotFound(writer, request)
		}), false)

		_, err := tested.runWith("", "status", nil)
		if !errors.Is(err, action.ErrUnsupported) {
			t.Errorf("%s with the global password alone: %v; want %v", family, err, action.ErrUnsupported)
		}
	}

	asked.Range(func(path, _ any) bool {
		t.Errorf("the phone was asked for %v", path)

		return true
	})
}

func TestGrandstreamRefusedLogin(t *testing.T) {
	t.Parallel()

	tested := newRig(t, Grandstream, http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		write(writer, "Your login password was not recognized.")
	}), false)

	_, err := tested.run("check", nil)
	if !errors.Is(err, errLogin) {
		t.Errorf("check with a refused password: %v; want %v", err, errLogin)
	}
}

// A status page with no port the pattern knows tells nothing about calls, which a reboot would cut.
func TestGrandstreamRefusesARebootWithoutACallState(t *testing.T) {
	t.Parallel()

	adapter := newGrandstreamAdapter(false)
	tested := newRig(t, Grandstream, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path == gsStatus {
			write(writer, "<tr><td align=right><b>Product Model: </b></td><td>HT813</td></tr>"+
				"<tr><td>FXO</td><td><b>Off Hook</b></td><td><b>103</b></td><td><b>Registered</b></td></tr>")

			return
		}

		adapter.ServeHTTP(writer, request)
	}), false)

	output, err := tested.run("reboot", nil)
	if err == nil || adapter.reboots != 0 {
		t.Fatalf("reboot without a call state = %v after %d reboots, output %q", err, adapter.reboots, output)
	}
}

// A run that ends in the first read after the login still logs out: the phone takes few sessions.
func TestARunCutAfterTheLoginLogsOut(t *testing.T) {
	t.Parallel()

	for _, test := range []struct {
		phone  http.Handler
		name   string
		first  string
		logout string
		secure bool
	}{
		{
			name: "API", phone: newAPIPhone(t), first: apiInfo, logout: apiLogout, secure: true,
		},
		{
			name: "servlet", phone: newServletPhone(t), first: servletPage + servletStatus, logout: servletLogout, secure: false,
		},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()

			var logged, loggedOut atomic.Bool

			tested := newRig(t, Yealink, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				target := request.URL.RequestURI()

				switch {
				case strings.HasPrefix(target, test.logout):
					loggedOut.Store(true)
					answerOK(writer, nil)
				case logged.Load() && strings.HasPrefix(target, test.first):
					cancel()
					// An answer could still arrive before the client sees the end of its run. The server only
					// notices that the client left once it has read the request.
					_, _ = io.Copy(io.Discard, request.Body) //nolint:errcheck // See above.
					<-request.Context().Done()
				default:
					test.phone.ServeHTTP(writer, request)
					logged.Store(logged.Load() || request.FormValue("username") == webUser)
				}
			}), test.secure)

			_, err := tested.runIn(ctx, "    password: "+webPassword+"\n", "status", nil)
			if !errors.Is(err, context.Canceled) || !loggedOut.Load() {
				t.Errorf("status cut after the login: %v, logged out %v; want %v and true", err, loggedOut.Load(),
					context.Canceled)
			}
		})
	}
}

// An argument the phone cannot take is refused before the login, which a locked web would count.
func TestWrongPhoneArgumentsDoNotLogIn(t *testing.T) {
	t.Parallel()

	phone := newAPIPhone(t)
	tested := newRig(t, Yealink, phone, true)
	path := filepath.Join(tested.backups, "phone1-x.cfg")

	err := os.WriteFile(path, []byte("P1=1\n"), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	for name, args := range map[string]map[string]any{
		"dns":           {paramServers: "dns.example"},
		"firmware":      {paramImage: image(t, "T46U.zip")},
		uniform.Restore: {uniform.ParamFile: filepath.Base(path)},
	} {
		_, err := tested.run(name, args)
		if !errors.Is(err, action.ErrArguments) || phone.logins != 0 {
			t.Errorf("%s %v: %v after %d logins; want %v and none", name, args, err, phone.logins, action.ErrArguments)
		}
	}
}

// instead answers calls to path with other, and the rest as phone.
func instead(phone http.Handler, path string, other http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.URL.Path == path {
			other(writer, request)

			return
		}

		phone.ServeHTTP(writer, request)
	})
}

func TestAPageIsNoBackupOfTheAPI(t *testing.T) {
	t.Parallel()

	tested := newRig(t, Yealink, instead(newAPIPhone(t), apiConfig,
		func(writer http.ResponseWriter, _ *http.Request) {
			write(writer, "<!DOCTYPE html><html><head><title>Login</title></head><body></body></html>")
		}), true)

	output, err := tested.run(uniform.Backup, nil)
	if !errors.Is(err, errAnswer) {
		t.Errorf("backup of a page: %v, output %q; want %v", err, output, errAnswer)
	}

	files, err := os.ReadDir(tested.backups)
	if err != nil || len(files) != 0 {
		t.Errorf("backup of a page saved %v, %v; want nothing", files, err)
	}
}

// The API refuses a restore by the status of an answer that is no JSON; it does not restart then.
func TestARestoreTheAPIRefusesByStatusFails(t *testing.T) {
	t.Parallel()

	phone := newAPIPhone(t)
	tested := newRig(t, Yealink, instead(phone, apiConfig, func(writer http.ResponseWriter, _ *http.Request) {
		http.Error(writer, "forbidden", http.StatusForbidden)
	}), true)

	err := os.WriteFile(filepath.Join(tested.backups, "phone1-x.bin"), []byte("config"), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	output, err := tested.run(uniform.Restore, map[string]any{uniform.ParamFile: "phone1-x.bin"})
	if !errors.Is(err, errAnswer) || phone.logouts != 1 || len(tested.waits()) != 0 {
		t.Errorf("restore answered with 403: %v, output %q, %d logouts, waits %q; want %v, a logout and no wait",
			err, output, phone.logouts, tested.waits(), errAnswer)
	}
}

// Without the address mode the DNS setting is unknown, not that of a static address.
func TestDNSOfTheAPINeedsTheAddressMode(t *testing.T) {
	t.Parallel()

	phone := newAPIPhone(t)
	phone.network = map[string]string{}

	output, err := newRig(t, Yealink, phone, true).run("dns", nil)
	if !errors.Is(err, errAnswer) {
		t.Errorf("dns without %s: %v, output %q; want %v", yealinkWanType, err, output, errAnswer)
	}
}

// The phone opens the session with the login, even if its answer does not arrive whole.
func TestALoginCutShortLogsOut(t *testing.T) {
	t.Parallel()

	recent := newServletPhone(t)
	recent.rsaOnly = true

	for _, test := range []struct {
		phone         http.Handler
		name          string
		login, logout string
		secure        bool
	}{
		{name: "API", phone: newAPIPhone(t), login: apiLogin, logout: apiLogout, secure: true},
		{name: "servlet", phone: newServletPhone(t), login: servletLogin, logout: servletLogout, secure: false},
		{name: "servlet 69.86", phone: recent, login: servletLogin, logout: servletLogout, secure: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			var logouts atomic.Int32

			tested := newRig(t, Yealink, http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
				switch target := request.URL.RequestURI(); {
				case target == test.login:
					writer.Header().Set("Content-Length", "4096")
				case strings.HasPrefix(target, test.logout):
					logouts.Add(1)
				}

				test.phone.ServeHTTP(writer, request)
			}), test.secure)

			_, err := tested.run("status", nil)
			if err == nil || logouts.Load() != 1 {
				t.Fatalf("a login cut short = %v with %d logouts; want 1", err, logouts.Load())
			}
		})
	}
}

// clearListener keeps what arrives at a port before its TLS; hangsUp closes the connection of who does not start one,
// as most devices do, instead of answering 400.
type clearListener struct {
	net.Listener

	seen    bytes.Buffer
	mu      sync.Mutex
	hangsUp bool
}

type clearConn struct {
	net.Conn

	to *clearListener
}

func (c *clearListener) Accept() (net.Conn, error) {
	conn, err := c.Listener.Accept()
	if err != nil {
		return nil, fmt.Errorf("accept: %w", err)
	}

	return &clearConn{Conn: conn, to: c}, nil
}

func (c *clearConn) Read(data []byte) (int, error) {
	size, err := c.Conn.Read(data)

	c.to.mu.Lock()
	defer c.to.mu.Unlock()

	_, _ = c.to.seen.Write(data[:size]) //nolint:errcheck // A bytes.Buffer always takes it.

	if c.to.hangsUp && bytes.HasPrefix(data[:size], []byte("GET ")) {
		return 0, io.EOF
	}

	return size, err //nolint:wrapcheck // The TLS server looks for io.EOF.
}

// An address may name the port of the HTTPS web, as behind a port forward: HTTP gets an error there, and the password
// must not follow it.
func TestGrandstreamAtAnHTTPSPort(t *testing.T) {
	t.Parallel()

	for _, test := range []struct{ recent, hangsUp bool }{
		{recent: false, hangsUp: false}, {recent: true, hangsUp: false}, {recent: true, hangsUp: true},
	} {
		t.Run(fmt.Sprintf("%+v", test), func(t *testing.T) {
			t.Parallel()

			tested := newRig(t, Grandstream, newGrandstreamAdapter(test.recent), false)
			tested.server.Close()

			server := httptest.NewUnstartedServer(newGrandstreamAdapter(test.recent))
			wire := &clearListener{
				Listener: server.Listener, seen: bytes.Buffer{}, mu: sync.Mutex{}, hangsUp: test.hangsUp,
			}
			server.Listener = wire
			server.Config.ErrorLog = log.New(io.Discard, "", 0)
			server.StartTLS()
			t.Cleanup(server.Close)

			tested.server = server
			output, err := tested.run("status", nil)

			wire.mu.Lock()
			defer wire.mu.Unlock()

			if err != nil || strings.Contains(wire.seen.String(), "P2=") {
				t.Fatalf("status = %v\n%s\nin the clear: %q", err, output, wire.seen.String())
			}
		})
	}
}

// The directory of the backups holds the .cfg files of switches and radios too.
func TestRestoreAndFirmwareRefuseAFileOfAnotherDevice(t *testing.T) {
	t.Parallel()

	const (
		login  = "<html><body>login</body></html>"
		update = "firmware"
	)

	for _, test := range []struct{ family, function, file, data string }{
		{family: Grandstream, function: uniform.Restore, file: "sw1-x.cfg", data: "! switch\nhostname sw1\n"},
		{family: Grandstream, function: uniform.Restore, file: "phone1-x.cfg", data: login},
		{family: Yealink, function: uniform.Restore, file: "phone1-x.bin", data: login},
		{family: Grandstream, function: update, file: "image.bin", data: ""},
		{family: Yealink, function: update, file: "image.rom", data: ""},
	} {
		sent := 0
		tested := newRig(t, test.family, http.HandlerFunc(func(http.ResponseWriter, *http.Request) { sent++ }), false)
		path := filepath.Join(tested.backups, test.file)

		err := os.WriteFile(path, []byte(test.data), 0o600)
		if err != nil {
			t.Fatal(err)
		}

		args := map[string]any{uniform.ParamFile: test.file}
		if test.data == "" {
			args = map[string]any{paramImage: path}
		}

		_, err = tested.run(test.function, args)
		if !errors.Is(err, action.ErrArguments) || sent != 0 {
			t.Errorf(
				"%s %s of %q = %v after %d requests; want it refused",
				test.family,
				test.function,
				test.data,
				err,
				sent,
			)
		}
	}
}
