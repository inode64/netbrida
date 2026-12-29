package switches

import (
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"fmt"
	"regexp"
	"strings"
)

var (
	pemMarkers  = regexp.MustCompile(`-{5}(BEGIN|END) PUBLIC KEY-{5}`)
	base64Words = regexp.MustCompile(`[A-Za-z0-9+/=]+`)
)

// JSEncrypt encrypts plain as the JSEncrypt library of D-Link web pages does: RSA PKCS #1 v1.5 with the
// public key the page loads, in base64. script is that JavaScript, which carries the key as bare base64
// or as a PEM block split across string lines.
func JSEncrypt(script []byte, plain string) (string, error) {
	text := strings.ReplaceAll(strings.ReplaceAll(string(script), "\r", ""), "\\\n", "")
	text = pemMarkers.ReplaceAllString(text, " ")

	longest := ""
	for _, word := range base64Words.FindAllString(text, -1) {
		if len(word) > len(longest) {
			longest = word
		}
	}

	der, err := base64.StdEncoding.DecodeString(longest)
	if err != nil {
		return "", fmt.Errorf("%w: no public key in the login script: %w", ErrUnexpected, err)
	}

	parsed, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return "", fmt.Errorf("%w: login key: %w", ErrUnexpected, err)
	}

	key, isRSA := parsed.(*rsa.PublicKey)
	if !isRSA {
		return "", fmt.Errorf("%w: the login key is not RSA", ErrUnexpected)
	}

	encrypted, err := EncryptLogin(key, plain)
	if err != nil {
		return "", err
	}

	return base64.StdEncoding.EncodeToString(encrypted), nil
}

// EncryptLogin uses the PKCS #1 v1.5 padding required by the D-Link and Omada web logins.
func EncryptLogin(key *rsa.PublicKey, plain string) ([]byte, error) {
	encrypted, err := rsa.EncryptPKCS1v15(rand.Reader, key, []byte(plain)) //nolint:staticcheck // See above.
	if err != nil {
		return nil, fmt.Errorf("encrypt for the login: %w", err)
	}

	return encrypted, nil
}
