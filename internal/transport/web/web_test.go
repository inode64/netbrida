package web_test

import (
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"

	"github.com/inode64/netbrida/internal/transport/web"
)

func host(server *httptest.Server) string {
	return strings.TrimPrefix(strings.TrimPrefix(server.URL, "http://"), "https://")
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

	session := web.New(host(server))
	session.UseHTTPS()

	// The certificate is self-signed, as on devices.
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
