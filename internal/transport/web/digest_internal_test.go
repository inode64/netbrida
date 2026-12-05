package web

import (
	"crypto/md5" //nolint:gosec // The RFC 2617 example is MD5.
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"strings"
	"testing"
)

// The user and the URI of the examples of RFC 2617 and 7616.
const (
	rfcUser = "Mufasa"
	rfcURI  = "/dir/index.html"
)

func TestDigestResponseMatchesTheRFCExamples(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		answer digestAnswer
		want   string
	}{
		"RFC 2617 3.5 (MD5)": {answer: digestAnswer{
			newHash: md5.New, user: rfcUser, password: "Circle Of Life", realm: "testrealm@host.com",
			nonce: "dcd98b7102dd2f0e8b11d0f600bfb0c093", method: http.MethodGet, uri: rfcURI,
			qop: qopAuth, cnonce: "0a4f113b",
		}, want: "6629fae49393a05397450978507c4ef1"},
		"RFC 7616 3.9.1 (SHA-256)": {answer: digestAnswer{
			newHash: sha256.New, user: rfcUser, password: "Circle of Life", realm: "http-auth@example.org",
			nonce: "7ypf/xlj9XXwfDPEoM4URrv/xwf94BcCAzFZH4GiTo0v", method: http.MethodGet, uri: rfcURI,
			qop: qopAuth, cnonce: "f2/wE4q74E6zIJEtWaHKaf5wv/H5QzzpXusqGemxURZJ",
		}, want: "753927fa0e85d155564e2e272a28d1802ca10daf4496794697cf8db5856cb6c1"},
		// RFC 2069 has no qop: H(H(A1):nonce:H(A2)), with the MD5 of A1 and A2 of the RFC 2617 example.
		"RFC 2069 (no qop)": {answer: digestAnswer{
			newHash: md5.New, user: rfcUser, password: "Circle Of Life", realm: "testrealm@host.com",
			nonce: "dcd98b7102dd2f0e8b11d0f600bfb0c093", method: http.MethodGet, uri: rfcURI,
			qop: "", cnonce: "",
		}, want: md5hex("939e7578ed9e3c518a452acee763bce9:dcd98b7102dd2f0e8b11d0f600bfb0c093:" +
			"39aff3a2bab6126f332b942af96d3366")},
	} {
		if got := test.answer.response(); got != test.want {
			t.Errorf("%s: response %s; want %s", name, got, test.want)
		}
	}
}

func md5hex(text string) string {
	sum := md5.Sum([]byte(text)) //nolint:gosec // The RFC examples are MD5.

	return hex.EncodeToString(sum[:])
}

func TestDigestChallengeKeepsQuotedCommas(t *testing.T) {
	t.Parallel()

	header := http.Header{}
	header.Add("WWW-Authenticate", `Basic realm="old"`)
	header.Add("WWW-Authenticate", `Digest qop="auth,auth-int", realm="IP Camera(J3974)", nonce="a,b", stale="FALSE"`)

	challenge, err := digestChallenge(header)
	if err != nil {
		t.Fatal(err)
	}

	if challenge["realm"] != "IP Camera(J3974)" || challenge["nonce"] != "a,b" || challenge["qop"] != "auth,auth-int" ||
		challenge["stale"] != "FALSE" {
		t.Fatalf("challenge = %v", challenge)
	}

	authorization, err := (&credentials{user: "admin", password: "secret"}).authorization(header, http.MethodGet,
		"http://192.0.2.1/ISAPI/System/deviceInfo?format=json")
	if err != nil {
		t.Fatal(err)
	}

	for _, want := range []string{`uri="/ISAPI/System/deviceInfo?format=json"`, "qop=auth,", "nc=00000001"} {
		if !strings.Contains(authorization, want) {
			t.Errorf("authorization %q lacks %s", authorization, want)
		}
	}
}
