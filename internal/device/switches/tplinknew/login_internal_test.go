package tplinknew

import (
	"crypto/rand"
	"crypto/rsa"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/inode64/netbrida/internal/device/switches"
	"github.com/inode64/netbrida/internal/transport/web"
)

const (
	keyPath   = "/data/rsakey.json"
	loginPath = "/data/login.json"
	testUser  = "operator"
)

func TestOmadaEncryptedLogin(t *testing.T) {
	t.Parallel()

	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}

	var attempts atomic.Int32

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		body, _ := io.ReadAll(request.Body) //nolint:errcheck // Test server.
		if request.Method == http.MethodPost && request.URL.Path == keyPath && string(body) == readModel {
			const reply = `{"success":true,"data":{"nn":"%x","ee":"010001","encryptType":1}}`

			_, _ = fmt.Fprintf(writer, reply, key.N) //nolint:errcheck // Test server.

			return
		}

		attempts.Add(1)

		var form map[string]string
		if request.Method != http.MethodPost || request.URL.Path != loginPath || json.Unmarshal(body, &form) != nil ||
			form["operation"] != "write" || form["username"] != testUser || form["nn"] != key.N.Text(16) ||
			!validPassword(key, form["password"]) {
			http.Error(writer, `{"success":false,"errorcode":6}`, http.StatusBadRequest)

			return
		}

		reply := answer(loginPath, `{"password":"`+testPassword+`"}`)
		_, _ = io.WriteString(writer, reply) //nolint:errcheck // Test server.
	}))
	t.Cleanup(server.Close)

	session, err := login(t.Context(), web.New(strings.TrimPrefix(server.URL, "http://")), testUser, testPassword)
	if err != nil || session.Token() != testTID || attempts.Load() != 1 {
		t.Fatalf("encrypted login error %v, attempts %d", err, attempts.Load())
	}
}

// Firmware older than the encrypted login answers the key model it does not know with a success without data: a
// T2600G-28TS v4 and a TL-SG3428 v2 the first way, an SG3210 v3.20 the second.
func TestLoginWithoutAKeySendsTheOldForm(t *testing.T) {
	t.Parallel()

	for _, reply := range []string{
		`{"auth":false,"success":true,"timeout":false}`,
		`{"auth":false,"mByCtrl":false,"success":true,"timeout":false}`,
	} {
		sent := make(chan string, 2)

		server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			body, _ := io.ReadAll(request.Body) //nolint:errcheck // Test server.
			if request.URL.Path == keyPath {
				_, _ = io.WriteString(writer, reply) //nolint:errcheck // Test server.

				return
			}

			sent <- string(body)

			_, _ = io.WriteString(writer, answer(request.URL.Path, string(body))) //nolint:errcheck // Test server.
		}))
		t.Cleanup(server.Close)

		session, err := login(t.Context(), web.New(strings.TrimPrefix(server.URL, "http://")), testUser, testPassword)
		if err != nil || session.Token() != testTID || len(sent) != 1 {
			t.Fatalf("key %s: login error %v, %d logins sent; want one that works", reply, err, len(sent))
		}

		want := `{"operation":"write","password":"` + testPassword + `","username":"` + testUser + `"}`
		if got := <-sent; got != want {
			t.Errorf("key %s: login sent %s; want %s", reply, got, want)
		}
	}
}

func validPassword(key *rsa.PrivateKey, value string) bool {
	data, err := hex.DecodeString(value)
	if err != nil {
		return false
	}

	plain, err := rsa.DecryptPKCS1v15(nil, key, data) //nolint:staticcheck // Matches the Omada web login.

	return err == nil && string(plain) == testPassword
}

func TestOmadaInvalidKeySendsNoCredentials(t *testing.T) {
	t.Parallel()

	for _, reply := range []string{
		`{"success":true,"data":`,
		`{"success":false,"errorcode":6}`,
		`{"success":true,"data":{"nn":"zz","ee":"010001","encryptType":1}}`,
		`{"success":true,"data":{"nn":"abcd","ee":"zz","encryptType":1}}`,
		`{"success":true,"data":{"nn":"abcd","ee":"010001","encryptType":9}}`,
		`{"success":true,"data":{}}`,
		`{"auth":false,"timeout":false}`,
	} {
		var sent atomic.Bool

		server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			if request.URL.Path != keyPath {
				sent.Store(true)
			}

			_, _ = io.WriteString(writer, reply) //nolint:errcheck // Test server.
		}))
		t.Cleanup(server.Close)

		_, err := login(t.Context(), web.New(strings.TrimPrefix(server.URL, "http://")), testUser, testPassword)
		if !errors.Is(err, switches.ErrBlocked) || sent.Load() {
			t.Fatalf("key %s: login error %v, sent credentials %v", reply, err, sent.Load())
		}
	}
}
