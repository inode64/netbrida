package web

import (
	"crypto/md5" //nolint:gosec // Cameras ask for HTTP Digest with MD5 (RFC 2617); the device chooses it, not us.
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"net/http"
	"net/url"
	"slices"
	"strings"
)

// ErrDigest reports an authentication challenge this client does not answer.
var ErrDigest = errors.New("unsupported authentication challenge")

const (
	digestScheme = "digest"
	qopAuth      = "auth"
	// firstUse is the nonce count of the only request each challenge answers.
	firstUse = "00000001"
)

// Digest answers an HTTP Digest challenge (RFC 7616) with user and password, as the API of IP cameras asks:
// the request goes first without credentials and, when the device answers 401 with a challenge, once more
// answering it. A second 401 is returned as the answer, so a wrong password costs a single attempt.
func Digest(user, password string) Option {
	return func(s *settings) { s.digest = &credentials{user: user, password: password} }
}

type credentials struct {
	user, password string
}

// authorization is the Authorization header that answers the Digest challenge of header for a request.
func (c *credentials) authorization(header http.Header, method, target string) (string, error) {
	challenge, err := digestChallenge(header)
	if err != nil {
		return "", err
	}

	newHash, err := digestHash(challenge["algorithm"])
	if err != nil {
		return "", err
	}

	address, err := url.Parse(target)
	if err != nil {
		return "", fmt.Errorf("digest uri: %w", err)
	}

	answer := &digestAnswer{
		newHash: newHash, user: c.user, password: c.password, realm: challenge["realm"], nonce: challenge["nonce"],
		method: method, uri: address.RequestURI(), qop: "", cnonce: "",
	}

	offered := strings.Split(strings.ReplaceAll(challenge["qop"], " ", ""), ",")

	switch {
	case slices.Contains(offered, qopAuth):
		answer.qop, answer.cnonce = qopAuth, rand.Text()
	// RFC 2069: a challenge without qop is answered without nonce count or client nonce.
	case challenge["qop"] != "":
		return "", fmt.Errorf("%w: digest qop %q", ErrDigest, challenge["qop"])
	}

	fields := []string{
		`username="` + c.user + `"`, `realm="` + answer.realm + `"`, `nonce="` + answer.nonce + `"`,
		`uri="` + answer.uri + `"`, `response="` + answer.response() + `"`,
	}

	if algorithm := challenge["algorithm"]; algorithm != "" {
		fields = append(fields, "algorithm="+algorithm)
	}

	if answer.qop != "" {
		fields = append(fields, "qop="+answer.qop, "nc="+firstUse, `cnonce="`+answer.cnonce+`"`)
	}

	if opaque, ok := challenge["opaque"]; ok {
		fields = append(fields, `opaque="`+opaque+`"`)
	}

	return "Digest " + strings.Join(fields, ", "), nil
}

// digestAnswer holds what the response of a Digest answer is computed from.
type digestAnswer struct {
	newHash                                                func() hash.Hash
	user, password, realm, nonce, method, uri, qop, cnonce string
}

// response is the request digest of RFC 7616 section 3.4.1, or of RFC 2069 without qop.
func (a *digestAnswer) response() string {
	secret := a.hex(a.user + ":" + a.realm + ":" + a.password)
	request := a.hex(a.method + ":" + a.uri)

	if a.qop == "" {
		return a.hex(secret + ":" + a.nonce + ":" + request)
	}

	return a.hex(strings.Join([]string{secret, a.nonce, firstUse, a.cnonce, a.qop, request}, ":"))
}

func (a *digestAnswer) hex(text string) string {
	digest := a.newHash()
	digest.Write([]byte(text)) //nolint:errcheck // Writing to a hash never fails.

	return hex.EncodeToString(digest.Sum(nil))
}

// digestHash is the hash an algorithm names: MD5 when the challenge names none.
func digestHash(algorithm string) (func() hash.Hash, error) {
	switch strings.ToUpper(algorithm) {
	case "", "MD5":
		return md5.New, nil
	case "SHA-256":
		return sha256.New, nil
	default:
		return nil, fmt.Errorf("%w: digest algorithm %s", ErrDigest, algorithm)
	}
}

// digestChallenge reads the parameters of the first Digest challenge among the WWW-Authenticate headers.
func digestChallenge(header http.Header) (map[string]string, error) {
	var schemes []string

	for _, value := range header.Values("WWW-Authenticate") {
		scheme, parameters, _ := strings.Cut(strings.TrimSpace(value), " ")
		if strings.EqualFold(scheme, digestScheme) {
			return challengeParameters(parameters), nil
		}

		schemes = append(schemes, scheme)
	}

	return nil, fmt.Errorf("%w: the device asks for %q, not Digest", ErrDigest, strings.Join(schemes, ", "))
}

// challengeParameters reads name=value and name="value" pairs separated by commas; quoted values keep
// their commas.
func challengeParameters(text string) map[string]string {
	parameters := map[string]string{}

	for {
		text = strings.TrimLeft(text, " ,")

		name, rest, found := strings.Cut(text, "=")
		if !found {
			return parameters
		}

		var value string

		if quoted, ok := strings.CutPrefix(rest, `"`); ok {
			value, rest, _ = strings.Cut(quoted, `"`)
		} else {
			value, rest, _ = strings.Cut(rest, ",")
		}

		parameters[strings.ToLower(strings.TrimSpace(name))] = strings.TrimSpace(value)
		text = rest
	}
}

// DigestPost answers a challenge obtained by GET on the same device and realm.
// Embedded servers may close a large unauthenticated upload before returning a 401.
func DigestPost(header http.Header, path, user, password string) (Option, error) {
	creds := credentials{user: user, password: password}

	value, err := creds.authorization(header, http.MethodPost, path)
	if err != nil {
		return nil, err
	}

	return Header("Authorization", value), nil
}
