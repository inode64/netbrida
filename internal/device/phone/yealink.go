package phone

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"regexp"
	"strconv"

	"github.com/inode64/netbrida/internal/action"
	"github.com/inode64/netbrida/internal/transport/web"
)

// Settings of the network page that both Yealink webs name alike.
const (
	yealinkWanType      = "NetworkWanType"
	yealinkStaticDNS    = "NetworkWanStaticDNSEnable"
	yealinkPrimaryDNS   = "NetworkWanStaticPriDns"
	yealinkSecondaryDNS = "NetworkWanStaticSecDns"
	// yealinkDHCP is the NetworkWanType of a phone that takes its address from DHCP.
	yealinkDHCP = "0"
	// yealinkServers is how many DNS servers the network page takes.
	yealinkServers = 2
	// yealinkBackup and yealinkImage end the names of configuration files and firmware images.
	yealinkBackup = ".bin"
	yealinkImage  = ".rom"
	enabled       = "1"
	disabled      = "0"
	hexBase       = 16
)

var (
	// errKey reports a login page without the public key the password is encrypted with.
	errKey = errors.New("no RSA public key in the login page")
	// errVector reports an AES iv that is not one block.
	errVector = errors.New("the AES iv is not one block")
)

// servletLoginForm is the login form of the servlet web of T2xG phones, which from firmware 69.86 on serve it
// over HTTPS only and jump there from HTTP. T4xU and later do not answer it over HTTP, or jump to HTTPS, and
// over HTTPS jump to their API.
const servletLoginForm = "/servlet?m=mod_listener&p=login&q=loginForm&jumpto=status"

// rsaModulus finds the public key the servlet web encrypts with.
var (
	rsaModulus  = regexp.MustCompile(`g_rsa_n\s*=\s*"([0-9A-Fa-f]+)"`)
	rsaExponent = regexp.MustCompile(`g_rsa_e\s*=\s*"([0-9A-Fa-f]+)"`)
)

// openYealink logs in to the servlet web of a T2xG phone or to the API of a later one: it asks for the
// servlet's login form over HTTP and then over HTTPS, which sends no password, so the attempts cost no login.
//
//nolint:ireturn // Each variant of the web is its own session type.
func openYealink(ctx context.Context, req *action.Request, password string) (managed, error) {
	session, err := web.NewWithTLS(req.Address(), req.Device.TLS.CAFile, req.Device.TLS.SkipVerify)
	if err != nil {
		return nil, err
	}

	page, found := servletForm(ctx, session)
	if !found {
		session.UseHTTPS()

		page, found = servletForm(ctx, session)
	}

	if found {
		return loginServlet(ctx, req, session, password, page)
	}

	return loginAPI(ctx, req, session, password)
}

// servletForm loads the servlet's login form, if the phone serves it with its public key.
func servletForm(ctx context.Context, session *web.Session) (string, bool) {
	page, err := session.Get(ctx, servletLoginForm)
	if err != nil || page.Status != http.StatusOK || !rsaModulus.MatchString(page.Text()) {
		return "", false
	}

	return page.Text(), true
}

// encryptRSA encrypts text for the web with RSA and the padding of PKCS #1 v1.5, as the jsbn library of its
// pages does, and writes it in hexadecimal. Yealink's login takes nothing else, so this follows the
// standard by hand rather than call the crypto/rsa function Go deprecates for new protocols.
func encryptRSA(modulus, exponent string, text []byte) (string, error) {
	key, okModulus := new(big.Int).SetString(modulus, hexBase)
	power, okExponent := new(big.Int).SetString(exponent, hexBase)

	if !okModulus || !okExponent || key.Sign() <= 0 || power.Sign() <= 0 {
		return "", fmt.Errorf("%w: %w", errAnswer, errKey)
	}

	size := (key.BitLen() + 7) / 8 //nolint:mnd // Bits to bytes.

	// Two leading bytes, at least eight of padding and the zero before the text.
	const overhead = 11
	if len(text) > size-overhead {
		return "", fmt.Errorf("%w: %d bytes do not fit a %d-bit key", errAnswer, len(text), key.BitLen())
	}

	block := make([]byte, size)
	block[1] = 2
	padding := block[2 : size-len(text)-1]

	for index := range padding {
		for padding[index] == 0 {
			_, err := rand.Read(padding[index : index+1])
			if err != nil {
				return "", fmt.Errorf("random padding: %w", err)
			}
		}
	}

	copy(block[size-len(text):], text)

	sealed := new(big.Int).Exp(new(big.Int).SetBytes(block), power, key).Text(hexBase)
	if len(sealed)%2 == 1 {
		sealed = "0" + sealed
	}

	return sealed, nil
}

// randomHex returns size random bytes in hexadecimal.
func randomHex(size int) (string, error) {
	data := make([]byte, size)

	_, err := rand.Read(data)
	if err != nil {
		return "", fmt.Errorf("random key: %w", err)
	}

	return hex.EncodeToString(data), nil
}

// randomFraction writes a random number as JavaScript's Math.random().toString() does, which the servlet web
// puts before the session in what it encrypts.
func randomFraction() (string, error) {
	limit := new(big.Int).Exp(big.NewInt(10), big.NewInt(16), nil) //nolint:mnd // Sixteen decimals.

	value, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return "", fmt.Errorf("random number: %w", err)
	}

	return "0." + strconv.FormatInt(value.Int64()+1, 10), nil
}

// encryptAES encrypts text with AES-128-CBC and zero padding under key and iv, given in hexadecimal, and
// writes it in base64, as CryptoJS does in the servlet web.
func encryptAES(keyHex, ivHex string, text []byte) (string, error) {
	key, err := hex.DecodeString(keyHex)
	if err != nil {
		return "", fmt.Errorf("AES key: %w", err)
	}

	vector, err := hex.DecodeString(ivHex)
	if err != nil {
		return "", fmt.Errorf("AES iv: %w", err)
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return "", fmt.Errorf("AES key: %w", err)
	}

	if len(vector) != aes.BlockSize {
		return "", fmt.Errorf("%w: %d bytes", errVector, len(vector))
	}

	padded := make([]byte, (len(text)+aes.BlockSize-1)/aes.BlockSize*aes.BlockSize)
	copy(padded, text)

	cipher.NewCBCEncrypter(block, vector).CryptBlocks(padded, padded)

	return base64.StdEncoding.EncodeToString(padded), nil
}

// yealinkState names an account state as the status pages of Yealink do.
func yealinkState(code string) string {
	const registering, registered = "registering", "registered"

	switch code {
	case "0":
		return "disabled"
	case "1", "-1", "4", "7", "8", "9", "10":
		return registering
	case "2", "5", "11":
		return registered
	case "3":
		return "register failed"
	case "6":
		return "inexistent"
	default:
		return "unknown (" + code + ")"
	}
}

// isPage tells a page of the web, such as the login the phone may answer instead of a file, from the file.
func isPage(body []byte) bool {
	// pageHead is how much of an answer tells a page from a file.
	const pageHead = 512

	return bytes.Contains(bytes.ToLower(body[:min(len(body), pageHead)]), []byte("<html"))
}

// yealinkDNS reads the DNS setting out of the network page's values.
func yealinkDNS(values map[string]string) (*dnsSetting, error) {
	if _, found := values[yealinkWanType]; !found {
		return nil, fmt.Errorf("%w: the network page has no %s", errAnswer, yealinkWanType)
	}

	setting := &dnsSetting{servers: nil, dhcp: values[yealinkWanType] == yealinkDHCP}
	if setting.dhcp && values[yealinkStaticDNS] != enabled {
		return setting, nil
	}

	for _, name := range []string{yealinkPrimaryDNS, yealinkSecondaryDNS} {
		if values[name] != "" {
			setting.servers = append(setting.servers, values[name])
		}
	}

	return setting, nil
}

// yealinkDNSValues are the network page's values that set setting.
func yealinkDNSValues(setting *dnsSetting) map[string]string {
	values := map[string]string{yealinkPrimaryDNS: "", yealinkSecondaryDNS: ""}

	if setting.dhcp {
		values[yealinkStaticDNS] = disabled
		if len(setting.servers) > 0 {
			values[yealinkStaticDNS] = enabled
		}
	}

	for index, name := range []string{yealinkPrimaryDNS, yealinkSecondaryDNS} {
		if index < len(setting.servers) {
			values[name] = setting.servers[index]
		}
	}

	return values
}
