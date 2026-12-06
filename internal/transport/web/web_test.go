package web_test

import (
	"bytes"
	"compress/gzip"
	"crypto/md5" //nolint:gosec // The test server checks HTTP Digest, which is MD5.
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/inode64/netbrida/internal/transport/web"
)

func host(server *httptest.Server) string {
	return strings.TrimPrefix(strings.TrimPrefix(server.URL, "http://"), "https://")
}

func caFile(t *testing.T, certificate *x509.Certificate) string {
	t.Helper()

	file := filepath.Join(t.TempDir(), "ca.pem")
	data := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Headers: nil, Bytes: certificate.Raw})

	err := os.WriteFile(file, data, 0o600)
	if err != nil {
		t.Fatal(err)
	}

	return file
}

func TestTLSRejectsUntrustedCertificateBeforeSendingCredentials(t *testing.T) {
	t.Parallel()

	var requests atomic.Int32

	server := httptest.NewTLSServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
	}))
	defer server.Close()

	session := web.New(host(server))
	session.UseHTTPS()

	_, err := session.Post(t.Context(), "/login", web.Values("password", "secret"))

	var authorityError x509.UnknownAuthorityError

	if !errors.As(err, &authorityError) || requests.Load() != 0 {
		t.Fatalf("untrusted TLS: error %v, requests %d; want rejection before HTTP", err, requests.Load())
	}
}

func TestFormsKeepOrderAndRedirectsNeedFollow(t *testing.T) {
	t.Parallel()

	var bodies []string

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		body, _ := io.ReadAll(request.Body) //nolint:errcheck // Test server.
		bodies = append(bodies, request.Method+" "+request.URL.RequestURI()+" "+string(body)+" "+
			request.Header.Get("Referer"))

		if request.URL.Path == "/form" {
			cookie := new(http.Cookie) //nolint:gosec // A test cookie; its attributes do not matter.
			cookie.Name, cookie.Value = "session", "abc"
			http.SetCookie(writer, cookie)
			http.Redirect(writer, request, "/done", http.StatusFound)

			return
		}

		//nolint:errcheck,gosec // A test server echoing the cookie back to the test.
		_, _ = io.WriteString(writer, "cookie="+request.Header.Get("Cookie"))
	}))
	defer server.Close()

	session := web.New(host(server))

	response, err := session.Post(t.Context(), "/form", web.Values("b", "2", "a", "x y&z"))
	if err != nil {
		t.Fatal(err)
	}

	if response.Status != http.StatusFound || response.Location != "/done" || session.Cookie("session") != "abc" {
		t.Fatalf("without Follow: status %d, location %q, cookie %q", response.Status, response.Location,
			session.Cookie("session"))
	}

	response, err = session.Post(t.Context(), "/form", web.Values("k", "v"), web.Follow(1),
		web.Query(web.Values("q", "1")), web.Referer("http://example.test/page"))
	if err != nil {
		t.Fatal(err)
	}

	if response.Text() != "cookie=session=abc" {
		t.Fatalf("followed body = %q", response.Text())
	}

	want := []string{
		"POST /form b=2&a=x+y%26z http://" + host(server) + "/",
		"POST /form?q=1 k=v http://example.test/page",
		"GET /done  http://example.test/page",
	}
	if strings.Join(bodies, "\n") != strings.Join(want, "\n") {
		t.Fatalf("requests:\n%s\nwant:\n%s", strings.Join(bodies, "\n"), strings.Join(want, "\n"))
	}
}

func TestTooManyRedirects(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		http.Redirect(writer, request, "/again", http.StatusFound)
	}))
	defer server.Close()

	_, err := web.New(host(server)).Get(t.Context(), "/", web.Follow(2))
	if !errors.Is(err, web.ErrRedirects) {
		t.Fatalf("error = %v; want ErrRedirects", err)
	}
}

func TestUndeclaredGzipAndLegacyTLS(t *testing.T) {
	t.Parallel()

	var packed bytes.Buffer

	writer := gzip.NewWriter(&packed)
	_, _ = writer.Write([]byte("<html>login</html>")) //nolint:errcheck // Writes to memory.
	_ = writer.Close()                                //nolint:errcheck // Writes to memory.

	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		_, _ = writer.Write(packed.Bytes()) //nolint:errcheck // Test server.
	}))
	defer server.Close()

	session, err := web.NewWithTLS(host(server), caFile(t, server.Certificate()), false)
	if err != nil {
		t.Fatal(err)
	}

	session.UseHTTPS()

	// Self-signed certificates must be explicitly trusted, as on devices.
	response, err := session.Get(t.Context(), "/")
	if err != nil {
		t.Fatal(err)
	}

	if !session.HTTPS() || response.Text() != "<html>login</html>" || !response.Success() {
		t.Fatalf("body = %q, status %d", response.Text(), response.Status)
	}
}

func TestMultipartKeepsFieldOrder(t *testing.T) {
	t.Parallel()

	var names []string

	server := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, request *http.Request) {
		reader, err := request.MultipartReader()
		if err != nil {
			return
		}

		for {
			part, err := reader.NextPart()
			if err != nil {
				return
			}

			data, _ := io.ReadAll(part) //nolint:errcheck // Test server.
			names = append(names, part.FormName()+"="+string(data)+"|"+part.FileName())
		}
	}))
	defer server.Close()

	file := t.TempDir() + "/image.bin"

	err := os.WriteFile(file, []byte("FW"), 0o600)
	if err != nil {
		t.Fatal(err)
	}

	fields := web.Values("Gambit", "G", "aa", "0")
	parts := append(fields.Parts(),
		web.Part{Name: "web_upload", Value: "", Path: file, File: "", Data: nil},
		web.FileData("restore", "startup.cfg", []byte("CFG")))

	_, err = web.New(host(server)).PostMultipart(t.Context(), "/upload", parts)
	if err != nil {
		t.Fatal(err)
	}

	if strings.Join(names, ",") != "Gambit=G|,aa=0|,web_upload=FW|image.bin,restore=CFG|startup.cfg" {
		t.Fatalf("parts = %v", names)
	}
}

// digestServer answers 401 with a Digest challenge until a request answers it for admin and password, which
// it checks with its own computation; requests counts every request.
func digestServer(t *testing.T, password string, requests *int) *httptest.Server {
	t.Helper()

	const realm, nonce = "Login to camera", "207847177"

	md5hex := func(text string) string {
		sum := md5.Sum([]byte(text)) //nolint:gosec // HTTP Digest is MD5, as the cameras ask.

		return hex.EncodeToString(sum[:])
	}

	return httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		*requests++

		fields := map[string]string{}

		for field := range strings.SplitSeq(strings.TrimPrefix(request.Header.Get("Authorization"), "Digest "), ", ") {
			name, value, _ := strings.Cut(field, "=")
			fields[name] = strings.Trim(value, `"`)
		}

		want := md5hex(strings.Join([]string{
			md5hex("admin:" + realm + ":" + password), nonce, fields["nc"], fields["cnonce"], "auth",
			md5hex(request.Method + ":" + request.URL.RequestURI()),
		}, ":"))
		if fields["response"] != want || fields["uri"] != request.URL.RequestURI() || fields["opaque"] != "o1" {
			writer.Header().Set("WWW-Authenticate",
				`Digest realm="`+realm+`", qop="auth", nonce="`+nonce+`", opaque="o1", algorithm=MD5`)
			writer.WriteHeader(http.StatusUnauthorized)

			return
		}

		_, _ = io.WriteString(writer, "type=IPC-HDW1431S") //nolint:errcheck // Test server.
	}))
}

func TestDigestAnswersTheChallengeOnce(t *testing.T) {
	t.Parallel()

	for password, want := range map[string]int{"right": http.StatusOK, "wrong": http.StatusUnauthorized} {
		requests := 0

		server := digestServer(t, "right", &requests)

		response, err := web.New(host(server)).Get(t.Context(), "/cgi-bin/magicBox.cgi?action=getDeviceType",
			web.Digest("admin", password))

		server.Close()

		if err != nil {
			t.Fatal(err)
		}

		// One request without credentials and one answering the challenge: a wrong password is tried once.
		if response.Status != want || requests != 2 {
			t.Fatalf("password %s: status %d after %d requests; want %d after 2", password, response.Status,
				requests, want)
		}
	}
}

func TestDigestRefusesAnotherScheme(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		writer.Header().Set("WWW-Authenticate", `Basic realm="camera"`)
		writer.WriteHeader(http.StatusUnauthorized)
	}))
	defer server.Close()

	_, err := web.New(host(server)).Get(t.Context(), "/", web.Digest("admin", "secret"))
	if !errors.Is(err, web.ErrDigest) {
		t.Fatalf("error = %v; want ErrDigest", err)
	}
}
