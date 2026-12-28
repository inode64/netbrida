package web_test

import (
	"bytes"
	"compress/gzip"
	"crypto/md5" //nolint:gosec // The test server checks HTTP Digest, which is MD5.
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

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

// serveRaw answers every connection with the parts of an answer as they are, after reading the request, each
// part a moment after the one before, as segments of their own; with hold, it keeps each connection open until
// the test ends, whatever the client asked.
func serveRaw(t *testing.T, hold bool, parts ...string) string {
	t.Helper()

	listener, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	done := make(chan struct{})

	t.Cleanup(func() {
		close(done)

		_ = listener.Close() //nolint:errcheck // Test listener.
	})

	go func() {
		for {
			conn, accepted := listener.Accept()
			if accepted != nil {
				return
			}

			go reply(conn, parts, hold, done)
		}
	}()

	return listener.Addr().String()
}

func reply(conn net.Conn, parts []string, hold bool, done <-chan struct{}) {
	defer conn.Close() //nolint:errcheck // Test connection.

	_, err := conn.Read(make([]byte, 4096))
	if err != nil {
		return
	}

	for index, part := range parts {
		if index > 0 {
			time.Sleep(50 * time.Millisecond)
		}

		_, err = io.WriteString(conn, part)
		if err != nil {
			return
		}
	}

	if hold {
		<-done
	}
}

// TestRepeatedStatusLineIsDropped serves what the CGI pages of a Grandstream HT812 send: the status line of
// the web server and then the page's own, with bare line feeds; with firmware 1.0.39, an error of the page's
// shell between the two.
func TestRepeatedStatusLineIsDropped(t *testing.T) {
	t.Parallel()

	const page = "HTTP/1.1 200 OK\nContent-Type: text/html\nSet-Cookie: session_id=5086b19bdfc;\n\n\n<html>status</html>"

	answers := map[string]string{
		"1.0.3":  "HTTP/1.0 200 OK\r\n" + page,
		"1.0.39": "HTTP/1.0 200 OK\r\nsh: missing ]\n" + page,
	}

	for firmware, answer := range answers {
		t.Run(firmware, func(t *testing.T) {
			t.Parallel()

			readSplitAnswer(t, answer)
		})
	}
}

// readSplitAnswer reads answer sent whole and split in two segments at several points: the HT812 sends the
// web server's line in a segment of its own, and a split in the next lines must not hide the page's either.
func readSplitAnswer(t *testing.T, answer string) {
	t.Helper()

	for split, at := range map[string]int{"whole": len(answer), "lines": 17, "inside": 19, "late": 33} {
		session := web.New(serveRaw(t, false, answer[:at], answer[at:]))

		response, err := session.Get(t.Context(), "/index")
		if err != nil {
			t.Fatalf("%s: %v", split, err)
		}

		if response.Status != http.StatusOK || !strings.Contains(response.Text(), "<html>status</html>") {
			t.Fatalf("%s: got %d %q", split, response.Status, response.Text())
		}

		if session.Cookie("session_id") != "5086b19bdfc" {
			t.Fatalf("%s: session_id = %q", split, session.Cookie("session_id"))
		}
	}
}

// TestHeaderLinesAreKept reads an answer with a single status line whose header lines the check for a second
// one goes through.
func TestHeaderLinesAreKept(t *testing.T) {
	t.Parallel()

	const answer = "HTTP/1.1 200 OK\r\nX-Powered-By: HTTP/1.1 server\r\nContent-Length: 4\r\n\r\nbody"

	response, err := web.New(serveRaw(t, false, answer[:17], answer[17:])).Get(t.Context(), "/")
	if err != nil {
		t.Fatal(err)
	}

	if response.Status != http.StatusOK || response.Text() != "body" ||
		response.Header.Get("X-Powered-By") != "HTTP/1.1 server" {
		t.Fatalf("got %d %q, header %v", response.Status, response.Text(), response.Header)
	}
}

// TestShortAnswerOnOpenConnection reads an answer shorter than the status line check looks at from a server
// that keeps the connection open although the client asks to close it, as some embedded servers do: the
// check must not wait for bytes that never come.
func TestShortAnswerOnOpenConnection(t *testing.T) {
	t.Parallel()

	address := serveRaw(t, true, "HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")

	response, err := web.New(address).Get(t.Context(), "/", web.Timeout(3*time.Second))
	if err != nil {
		t.Fatal(err)
	}

	if response.Status != http.StatusNoContent {
		t.Fatalf("status %d", response.Status)
	}
}

// An answer cut before the end it announced is no answer: half a configuration would be kept as a backup.
func TestAnAnswerCutHalfwayIsAnError(t *testing.T) {
	t.Parallel()

	const sized = "HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\nhostname sw-a\n"

	const unsized = "HTTP/1.1 200 OK\r\nConnection: close\r\n\r\nhostname sw-a\n"

	for name, test := range map[string]struct {
		answer string
		hold   bool
	}{
		"connection lost":        {answer: sized, hold: false},
		"timeout":                {answer: sized, hold: true},
		"timeout without length": {answer: unsized, hold: true},
		"chunk without its bytes": {
			answer: "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n400\r\nhostname sw-a\n", hold: false,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			response, err := web.New(serveRaw(t, test.hold, test.answer)).Get(t.Context(), "/config",
				web.Timeout(300*time.Millisecond))
			if err == nil {
				t.Fatalf("an answer cut after %d bytes is taken as whole: %q", len(response.Body), response.Text())
			}
		})
	}

	// Closing the connection is how an answer without a length ends.
	response, err := web.New(serveRaw(t, false, unsized)).Get(t.Context(), "/config")
	if err != nil || response.Text() != "hostname sw-a\n" {
		t.Fatalf("answer without a length = %+v, %v", response, err)
	}
}

// An IPv6 address goes in a URL between brackets, and its zone escaped, whoever writes it.
func TestIPv6AddressesAreBracketed(t *testing.T) {
	t.Parallel()

	for address, want := range map[string]string{
		"2001:db8::5":       "http://[2001:db8::5]/",
		"[2001:db8::5]":     "http://[2001:db8::5]/",
		"[2001:db8::5]:81":  "http://[2001:db8::5]:81/",
		"fe80::5%eth0":      "http://[fe80::5%25eth0]/",
		"192.0.2.9":         "http://192.0.2.9/",
		"192.0.2.9:81":      "http://192.0.2.9:81/",
		"sw1.example.com:1": "http://sw1.example.com:1/",
	} {
		got := web.New(address).URL("/")

		_, err := url.Parse(got)
		if err != nil || got != want {
			t.Errorf("URL of %s = %q, %v; want %q", address, got, err, want)
		}
	}
}

// A body longer than any a device sends is an error, not half a file.
func TestALongBodyIsNotCut(t *testing.T) {
	t.Parallel()

	const size = 64<<20 + 1

	for _, packed := range []bool{false, true} {
		server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
			body := io.WriteCloser(nopCloser{writer})
			if packed {
				body = gzip.NewWriter(writer)
			}

			_, _ = body.Write(make([]byte, size)) //nolint:errcheck // The client may stop reading.
			_ = body.Close()                      //nolint:errcheck // The same.
		}))
		t.Cleanup(server.Close)

		response, err := web.New(server.Listener.Addr().String()).Get(t.Context(), "/")
		if err == nil {
			t.Errorf("compressed %v: a body of %d bytes read as %d without an error", packed, size, len(response.Body))
		}
	}
}

type nopCloser struct{ io.Writer }

func (nopCloser) Close() error { return nil }

// A compressed answer cut short is no answer either, and net/http does not tell once it decodes it by itself.
func TestACompressedAnswerCutHalfwayIsAnError(t *testing.T) {
	t.Parallel()

	var packed bytes.Buffer

	writer := gzip.NewWriter(&packed)

	for line := range 2000 {
		_, _ = fmt.Fprintf(writer, "line %d %x\n", line, line*7919) //nolint:errcheck // Writes to memory.
	}

	_ = writer.Close() //nolint:errcheck // Writes to memory.

	whole := packed.String()
	heading := "HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\n"

	for name, answer := range map[string]string{
		// The names of the codings are not case-sensitive.
		"in capitals":        strings.ToUpper(heading) + "Connection: close\r\n\r\n" + whole[:len(whole)/2],
		"with its length":    heading + "Content-Length: " + strconv.Itoa(len(whole)) + "\r\n\r\n" + whole[:len(whole)/2],
		"without its length": heading + "Connection: close\r\n\r\n" + whole[:len(whole)/2],
	} {
		response, err := web.New(serveRaw(t, false, answer)).Get(t.Context(), "/config")
		if err == nil {
			t.Errorf("%s: %d bytes are taken as whole", name, len(response.Body))
		}
	}

	response, err := web.New(serveRaw(t, false, heading+"Connection: close\r\n\r\n"+whole)).Get(t.Context(), "/config")
	if err != nil || strings.Count(response.Text(), "\n") != 2000 {
		t.Fatalf("a whole compressed answer = %v", err)
	}
}
