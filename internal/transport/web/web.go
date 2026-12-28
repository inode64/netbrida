// Package web talks to the management web of a device as its browser pages do: a cookie session, form
// fields in the order the page sends them and no redirects unless asked for.
package web

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/inode64/netbrida/internal/hostlookup"
)

// DefaultTimeout bounds each request unless an option changes it.
const DefaultTimeout = 20 * time.Second

const (
	maxBody        = 64 << 20
	connectTimeout = 10 * time.Second
	userAgent      = "Mozilla/5.0"
	compression    = "gzip"
	formType       = "application/x-www-form-urlencoded"
	jsonType       = "application/json"
	httpsScheme    = "https"
	httpScheme     = "http"
	redirectBase   = 300
	redirectTop    = 400
)

// ErrRedirects reports a redirect chain longer than allowed.
var ErrRedirects = errors.New("too many redirects")

// errLong reports a body longer than any a device sends, which would be cut.
var errLong = errors.New("the answer is longer than the limit")

// ErrCA reports a CA file that contains no usable PEM certificates.
var ErrCA = errors.New("no CA certificates in PEM file")

// ErrTrust reports a session asked both to trust a CA file and to skip certificate verification.
var ErrTrust = errors.New("a CA file and skipping certificate verification exclude each other")

// Field is one form field.
type Field struct {
	Name, Value string
}

// Form is a list of fields kept in order: some devices read their forms positionally.
type Form []Field

// Add appends a field.
func (f *Form) Add(name, value string) { *f = append(*f, Field{Name: name, Value: value}) }

// Encode returns the fields as application/x-www-form-urlencoded; a nil form encodes as no fields.
func (f *Form) Encode() string {
	if f == nil {
		return ""
	}

	parts := make([]string, 0, len(*f))
	for _, field := range *f {
		parts = append(parts, url.QueryEscape(field.Name)+"="+url.QueryEscape(field.Value))
	}

	return strings.Join(parts, "&")
}

// Values builds a form from name and value pairs.
func Values(pairs ...string) Form {
	form := make(Form, 0, len(pairs)/2) //nolint:mnd // Pairs of name and value.
	for index := 0; index+1 < len(pairs); index += 2 {
		form.Add(pairs[index], pairs[index+1])
	}

	return form
}

// Part is one part of a multipart form: a value, the contents of the file at Path, or Data sent as a file
// named File.
type Part struct {
	Name, Value, Path, File string
	Data                    []byte
}

// FileData is a part carrying data as a file called name, as a browser sends a chosen file.
func FileData(field, name string, data []byte) Part {
	return Part{Name: field, Value: "", Path: "", File: name, Data: data}
}

// Parts turns form fields into parts, in order.
func (f *Form) Parts() []Part {
	if f == nil {
		return nil
	}

	parts := make([]Part, 0, len(*f))
	for _, field := range *f {
		parts = append(parts, Part{Name: field.Name, Value: field.Value, Path: "", File: "", Data: nil})
	}

	return parts
}

// Response is the outcome of a request.
type Response struct {
	Header   http.Header
	Location string
	Body     []byte
	Status   int
}

// Text returns the body as a string.
func (r *Response) Text() string { return string(r.Body) }

// Success reports a 2xx or 3xx status, the outcome form handlers return.
func (r *Response) Success() bool { return r.Status >= http.StatusOK && r.Status < redirectTop }

// Session is a cookie session with one device.
type Session struct {
	client *http.Client
	jar    *cookiejar.Jar
	host   string
	scheme string
}

// New starts a session with host over HTTP.
func New(host string) *Session {
	return newSession(host, nil, false)
}

// NewWithTLS starts a session whose HTTPS connections trust only the PEM certificates in caFile; empty uses the
// system trust store. Certificate validity and host names are checked unless skipVerify, which accepts any
// certificate, for old devices whose self-signed one has expired or does not name their address: the connection
// stays encrypted, but nothing proves it reaches the device.
func NewWithTLS(host, caFile string, skipVerify bool) (*Session, error) {
	if skipVerify {
		if caFile != "" {
			return nil, ErrTrust
		}

		return newSession(host, nil, true), nil
	}

	if caFile == "" {
		return New(host), nil
	}

	data, err := os.ReadFile(caFile) //nolint:gosec // The operator names the CA file in the configuration.
	if err != nil {
		return nil, fmt.Errorf("TLS CA file %s: %w", caFile, err)
	}

	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(data) {
		return nil, fmt.Errorf("TLS CA file %s: %w", caFile, ErrCA)
	}

	return newSession(host, roots, false), nil
}

func newSession(host string, roots *x509.CertPool, skipVerify bool) *Session {
	session := &Session{client: nil, jar: nil, host: urlHost(host), scheme: httpScheme}

	dialer := new(net.Dialer)
	dialer.Timeout = connectTimeout

	// No proxy from the environment: devices are on the local network.
	transport := new(http.Transport)
	transport.DialContext = func(ctx context.Context, network, address string) (net.Conn, error) {
		conn, err := hostlookup.Dial(ctx, dialer, network, address)
		if err != nil {
			return nil, err
		}

		return &statusConn{Conn: conn, reader: bufio.NewReader(conn), checked: false}, nil
	}
	transport.TLSHandshakeTimeout = connectTimeout
	// Some firmware supports only old TLS versions and suites; certificate verification still applies, unless
	// the device skips it.
	transport.TLSClientConfig = legacyTLS()
	transport.TLSClientConfig.RootCAs = roots
	// codeql[go/disabled-certificate-check] Only for a device whose configuration sets tls.skip_verify.
	transport.TLSClientConfig.InsecureSkipVerify = skipVerify //nolint:gosec // Only tls.skip_verify sets it.

	if skipVerify {
		fallback := &unverifiedDial{
			dial:   transport.DialContext,
			config: transport.TLSClientConfig,
			legacy: atomic.Bool{},
		}
		transport.DialTLSContext = fallback.DialTLSContext
	}

	// Embedded servers mishandle kept-alive connections; one connection per request, as curl does.
	transport.DisableKeepAlives = true

	session.client = new(http.Client)
	session.client.Transport = transport
	session.client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	session.ResetCookies()

	return session
}

// urlHost is host as a URL names it: an IPv6 address goes in brackets, and its zone escaped.
func urlHost(host string) string {
	address, err := netip.ParseAddr(host)
	if err != nil || address.Is4() {
		return host
	}

	return "[" + strings.Replace(host, "%", "%25", 1) + "]"
}

// statusStart begins the status line of an HTTP response.
const statusStart = "HTTP/"

// longestHead bounds how far into the header statusConn looks for a second status line: the lines before it
// are a few dozen bytes.
const longestHead = 512

// statusConn drops the first status line of a plain HTTP response that carries two, as the CGI pages of
// Grandstream HT81x adapters answer: their web server writes one and the page another, which net/http
// refuses as a malformed header. A TLS connection begins with no status line and passes through untouched.
type statusConn struct {
	net.Conn

	reader  *bufio.Reader
	checked bool
}

func (c *statusConn) Read(data []byte) (int, error) {
	if !c.checked {
		c.checked = true
		c.skipRepeatedStatus()
	}

	return c.reader.Read(data) //nolint:wrapcheck // net/http needs io.EOF as it is.
}

// skipRepeatedStatus drops everything before the second status line when one follows in the header: firmware
// 1.0.39 of the HT812 writes an error of the page's shell between the two. It never waits for a byte a valid
// answer need not hold, reading the header line by line and then one byte more while they spell statusStart
// or end it, so an answer the device keeps the connection of does not hang it; and it reads the lines however
// the device splits the answer in segments.
func (c *statusConn) skipRepeatedStatus() {
	if !c.statusAt(0) {
		return
	}

	for size := len(statusStart) + 1; size <= longestHead; size++ {
		head, err := c.reader.Peek(size)
		if err != nil {
			return
		}

		if head[size-1] != '\n' {
			continue
		}

		if c.statusAt(size) {
			_, _ = c.reader.Discard(size) //nolint:errcheck // The bytes are in the buffer.

			return
		}

		if c.blankAt(size) {
			return
		}
	}
}

// blankAt reports whether the line at offset is the empty one that ends the header.
func (c *statusConn) blankAt(offset int) bool {
	head, err := c.reader.Peek(offset + 1)
	if err != nil {
		return false
	}

	return head[offset] == '\r' || head[offset] == '\n'
}

// statusAt reports whether the answer holds statusStart at offset, peeking one byte more only while they match.
func (c *statusConn) statusAt(offset int) bool {
	for index := range len(statusStart) {
		head, err := c.reader.Peek(offset + index + 1)
		if err != nil || head[offset+index] != statusStart[index] {
			return false
		}
	}

	return true
}

func legacyTLS() *tls.Config {
	suites := make([]uint16, 0, len(tls.CipherSuites())+len(tls.InsecureCipherSuites()))
	for _, suite := range tls.CipherSuites() {
		suites = append(suites, suite.ID)
	}

	for _, suite := range tls.InsecureCipherSuites() {
		suites = append(suites, suite.ID)
	}

	config := new(tls.Config)
	config.MinVersion = tls.VersionTLS10 //nolint:gosec // Old device firmware speaks only TLS 1.0.
	config.CipherSuites = suites

	return config
}

// Host is the device address.
func (s *Session) Host() string { return s.host }

// UseHTTPS switches the session to HTTPS.
func (s *Session) UseHTTPS() { s.scheme = httpsScheme }

// WantsHTTPS tells from the first answer to a session over HTTP, or from how it failed, whether to try HTTPS: a
// refused connection or, when the address names the port, an answer of 400 or none, which is what a web that waits for
// TLS there gives. The same port does not speak both, so what was sent in the clear reached no web that could take it
// as a login.
func (s *Session) WantsHTTPS(response *Response, err error) bool {
	if s.HTTPS() {
		return false
	}

	_, _, bare := net.SplitHostPort(s.host)

	return errors.Is(err, syscall.ECONNREFUSED) ||
		bare == nil && (err != nil || response != nil && response.Status == http.StatusBadRequest)
}

// GetOverHTTPS switches the session to HTTPS and gets path, which failed over HTTP with plain, if it was no answer:
// when HTTPS fails too, the error tells both.
func (s *Session) GetOverHTTPS(ctx context.Context, path string, plain error, options ...Option) (*Response, error) {
	s.UseHTTPS()

	response, err := s.Get(ctx, path, options...)
	if err != nil && plain != nil {
		return nil, fmt.Errorf("%w; over HTTPS: %w", plain, err)
	}

	return response, err
}

// HTTPS reports whether the session uses HTTPS.
func (s *Session) HTTPS() bool { return s.scheme == httpsScheme }

// URL returns the absolute URL of path on the device.
func (s *Session) URL(path string) string { return s.scheme + "://" + s.host + path }

// ResetCookies forgets the session cookies.
func (s *Session) ResetCookies() {
	jar, _ := cookiejar.New(nil) //nolint:errcheck // New never fails without options.
	s.jar = jar

	if s.client != nil {
		s.client.Jar = jar
	}
}

// SetCookie stores a cookie the device expects but pages set from JavaScript.
func (s *Session) SetCookie(name, value string) {
	cookie := new(http.Cookie) //nolint:gosec // A client-side cookie the device reads, over HTTP too.
	cookie.Name, cookie.Value, cookie.Path = name, value, "/"

	for _, scheme := range []string{httpScheme, httpsScheme} {
		target := new(url.URL)
		target.Scheme, target.Host, target.Path = scheme, s.host, "/"
		s.jar.SetCookies(target, []*http.Cookie{cookie})
	}
}

// Cookie returns the value of a session cookie, empty when unset.
func (s *Session) Cookie(name string) string {
	target := new(url.URL)
	target.Scheme, target.Host, target.Path = s.scheme, s.host, "/"

	for _, cookie := range s.jar.Cookies(target) {
		if cookie.Name == name {
			return cookie.Value
		}
	}

	return ""
}

type settings struct {
	header    http.Header
	digest    *credentials
	referer   string
	query     Form
	timeout   time.Duration
	redirects int
}

// Option changes one request.
type Option func(*settings)

// Referer sends referer; by default the device root, as curl -e does.
func Referer(referer string) Option { return func(s *settings) { s.referer = referer } }

// Header adds a request header.
func Header(name, value string) Option { return func(s *settings) { s.header.Add(name, value) } }

// Timeout replaces the default time limit.
func Timeout(timeout time.Duration) Option { return func(s *settings) { s.timeout = timeout } }

// Follow follows up to limit redirects, as curl -L --max-redirs does.
func Follow(limit int) Option { return func(s *settings) { s.redirects = limit } }

// Query adds fields to the URL, as curl -G does.
func Query(form Form) Option { return func(s *settings) { s.query = append(s.query, form...) } }

// Get requests path.
func (s *Session) Get(ctx context.Context, path string, options ...Option) (*Response, error) {
	return s.Do(ctx, http.MethodGet, path, "", nil, options...)
}

// Post sends form as application/x-www-form-urlencoded.
func (s *Session) Post(ctx context.Context, path string, form Form, options ...Option) (*Response, error) {
	return s.Do(ctx, http.MethodPost, path, formType, []byte(form.Encode()), options...)
}

// PostJSON sends body as application/json.
func (s *Session) PostJSON(ctx context.Context, path string, body []byte, options ...Option) (*Response, error) {
	return s.Do(ctx, http.MethodPost, path, jsonType, body, options...)
}

// PostMultipart sends parts as multipart/form-data, in order.
func (s *Session) PostMultipart(ctx context.Context, path string, parts []Part, options ...Option) (*Response, error) {
	var body bytes.Buffer

	writer := multipart.NewWriter(&body)

	for _, part := range parts {
		err := writePart(writer, part)
		if err != nil {
			return nil, err
		}
	}

	err := writer.Close()
	if err != nil {
		return nil, fmt.Errorf("build form: %w", err)
	}

	// Go never sends Expect: 100-continue, which some upload handlers answer with 417.
	return s.Do(ctx, http.MethodPost, path, writer.FormDataContentType(), body.Bytes(), options...)
}

func writePart(writer *multipart.Writer, part Part) error {
	switch {
	case part.Path != "":
		file, err := os.Open(part.Path)
		if err != nil {
			return fmt.Errorf("open %s: %w", part.Path, err)
		}

		defer file.Close() //nolint:errcheck // Read-only; a close error cannot lose data.

		return writeFile(writer, part.Name, filepath.Base(part.Path), file)
	case part.File != "":
		return writeFile(writer, part.Name, part.File, bytes.NewReader(part.Data))
	default:
		err := writer.WriteField(part.Name, part.Value)
		if err != nil {
			return fmt.Errorf("build form field %s: %w", part.Name, err)
		}

		return nil
	}
}

func writeFile(writer *multipart.Writer, field, name string, content io.Reader) error {
	target, err := writer.CreateFormFile(field, name)
	if err != nil {
		return fmt.Errorf("build form file %s: %w", field, err)
	}

	_, err = io.Copy(target, content)
	if err != nil {
		return fmt.Errorf("form file %s: %w", field, err)
	}

	return nil
}

// Do sends one request and reads the whole response, following redirects only when asked.
func (s *Session) Do(
	ctx context.Context, method, path, contentType string, body []byte, options ...Option,
) (*Response, error) {
	set := &settings{
		header: http.Header{}, digest: nil, referer: s.URL("/"), query: nil, timeout: DefaultTimeout, redirects: 0,
	}
	for _, option := range options {
		option(set)
	}

	ctx, cancel := context.WithTimeout(ctx, set.timeout)
	defer cancel()

	target := s.URL(path)
	if len(set.query) > 0 {
		target += separator(path) + set.query.Encode()
	}

	for hop := 0; ; hop++ {
		response, err := s.exchange(ctx, method, target, contentType, body, set)
		if err != nil {
			return nil, err
		}

		if response.Status < redirectBase || response.Status >= redirectTop || response.Location == "" ||
			set.redirects == 0 {
			return response, nil
		}

		if hop >= set.redirects {
			return nil, fmt.Errorf("%s: %w", target, ErrRedirects)
		}

		next, err := url.Parse(target)
		if err == nil {
			next, err = next.Parse(response.Location)
		}

		if err != nil {
			return nil, fmt.Errorf("redirect from %s: %w", target, err)
		}

		// A redirected form is fetched with GET, as browsers and curl -L do.
		target, method, contentType, body = next.String(), http.MethodGet, "", nil
	}
}

func separator(path string) string {
	if strings.Contains(path, "?") {
		return "&"
	}

	return "?"
}

// exchange sends one request and, when it carries Digest credentials and the device asks for them, sends it
// once more answering the challenge.
func (s *Session) exchange(
	ctx context.Context, method, target, contentType string, body []byte, set *settings,
) (*Response, error) {
	response, err := s.send(ctx, method, target, contentType, body, set)
	if err != nil || set.digest == nil || response.Status != http.StatusUnauthorized {
		return response, err
	}

	authorization, err := set.digest.authorization(response.Header, method, target)
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", method, target, err)
	}

	answered := *set
	answered.header = set.header.Clone()
	answered.header.Set("Authorization", authorization)

	return s.send(ctx, method, target, contentType, body, &answered)
}

func (s *Session) send(
	ctx context.Context, method, target, contentType string, body []byte, set *settings,
) (*Response, error) {
	request, err := http.NewRequestWithContext(ctx, method, target, bytes.NewReader(body))
	if err != nil {
		return nil, fmt.Errorf("request %s: %w", target, err)
	}

	request.Header = set.header.Clone()
	request.Header.Set("User-Agent", userAgent)

	// Asked by net/http itself, it would decode the answer and drop its length, and one cut short would pass for whole.
	if method != http.MethodHead {
		request.Header.Set("Accept-Encoding", compression)
	}

	if set.referer != "" {
		request.Header.Set("Referer", set.referer)
	}

	if contentType != "" {
		request.Header.Set("Content-Type", contentType)
	}

	response, err := s.client.Do(request)
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", method, target, err)
	}

	defer response.Body.Close() //nolint:errcheck // The body has been read; a close error loses nothing.

	data, err := io.ReadAll(io.LimitReader(response.Body, maxBody+1))
	if len(data) > maxBody {
		return nil, fmt.Errorf("%s %s: %w", method, target, errLong)
	}

	// Some devices close TLS without notice after a complete answer; keep what arrived, unless the answer told
	// where it ends or ctx cut it: half a configuration would pass for a whole backup.
	cut := ctx.Err() != nil || response.ContentLength >= 0 || len(response.TransferEncoding) > 0
	if err != nil && (cut || len(data) == 0) {
		return nil, fmt.Errorf("%s %s: %w", method, target, err)
	}

	data, err = gunzip(data, strings.EqualFold(response.Header.Get("Content-Encoding"), compression))
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", method, target, err)
	}

	return &Response{
		Header: response.Header, Location: response.Header.Get("Location"), Body: data, Status: response.StatusCode,
	}, nil
}

// gunzip decodes a compressed body. Some devices do not say that theirs is, so without declared one that does not
// decode stays as it is.
func gunzip(data []byte, declared bool) ([]byte, error) {
	if len(data) < 2 || data[0] != 0x1f || data[1] != 0x8b {
		return data, nil
	}

	plain, err := inflate(data)
	if err != nil && !declared && !errors.Is(err, errLong) {
		return data, nil // The device sent it so.
	}

	return plain, err
}

func inflate(data []byte) ([]byte, error) {
	reader, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return nil, fmt.Errorf("decode the answer: %w", err)
	}

	plain, err := io.ReadAll(io.LimitReader(reader, maxBody+1))
	if err != nil {
		return nil, fmt.Errorf("decode the answer: %w", err)
	}

	if len(plain) > maxBody {
		return nil, errLong
	}

	return plain, nil
}
