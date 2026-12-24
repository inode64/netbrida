package notify

import (
	"bufio"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/inode64/netbrida/internal/config"
)

const (
	testToken    = "fixture-token"
	testUser     = "netbrida@example.net"
	testPassword = "Secret123"
	// goneUser is the recipient the fake server refuses.
	goneUser = "gone@example.net"
)

func testMessage() *Message {
	return &Message{Subject: "netbrida gateway: 1 new alert ñ", Body: "NEW alert <b> & café"}
}

func TestSlackPostsTheMessageEscapedAndHidesTheWebhook(t *testing.T) {
	t.Parallel()

	var text string

	server := httptest.NewTLSServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		var payload map[string]string

		err := json.NewDecoder(request.Body).Decode(&payload)
		if err != nil || request.Header.Get("Content-Type") != "application/json" {
			writer.WriteHeader(http.StatusBadRequest)

			return
		}

		text = payload["text"]

		if strings.Contains(request.URL.Path, "gone") {
			writer.WriteHeader(http.StatusNotFound)
			_, _ = io.WriteString(writer, "no_service") //nolint:errcheck // The test reads the status.
		}
	}))
	defer server.Close()

	slack := NewSlack(server.URL + "/services/T000/B000/" + testToken)
	slack.client = server.Client()

	err := slack.Send(t.Context(), testMessage())
	if err != nil || text != "*netbrida gateway: 1 new alert ñ*\n```\nNEW alert &lt;b&gt; &amp; café\n```" {
		t.Fatalf("Send = %v, text %q", err, text)
	}

	slack.webhook = server.URL + "/gone/" + testToken

	err = slack.Send(t.Context(), testMessage())
	if err == nil || !errors.Is(err, errRefused) || !strings.Contains(err.Error(), "404") ||
		!strings.Contains(err.Error(), "no_service") || strings.Contains(err.Error(), testToken) {
		t.Errorf("refused Send = %v", err)
	}

	server.Close()

	err = slack.Send(t.Context(), testMessage())
	if err == nil || strings.Contains(err.Error(), testToken) {
		t.Errorf("Send to a closed server = %v; want an error without the webhook", err)
	}
}

// session is what the fake SMTP server received.
type session struct {
	login, from, data string
	to                []string
	encrypted         bool
}

// smtpServer is an SMTP server on loopback that takes one mail per connection: it offers STARTTLS when
// startTLS is set, speaks TLS from the start when implicit is, and offers no login in clear.
type smtpServer struct {
	listener net.Listener
	tls      *tls.Config
	roots    *x509.CertPool
	sessions chan *session
	startTLS bool
	// hangsUp closes the connection at QUIT without an answer.
	hangsUp bool
}

func newSMTPServer(t *testing.T, startTLS, implicit bool) *smtpServer {
	t.Helper()

	// The certificate of httptest names 127.0.0.1.
	web := httptest.NewUnstartedServer(nil)
	web.StartTLS()

	certificate := web.TLS.Certificates[0]
	roots := x509.NewCertPool()
	roots.AddCert(web.Certificate())
	web.Close()

	settings := new(tls.Config)
	settings.Certificates = []tls.Certificate{certificate}
	settings.MinVersion = tls.VersionTLS12

	listener, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	if implicit {
		listener = tls.NewListener(listener, settings)
	}

	server := &smtpServer{
		listener: listener, tls: settings, roots: roots, sessions: make(chan *session, 1), startTLS: startTLS,
		hangsUp: false,
	}

	t.Cleanup(func() { _ = listener.Close() }) //nolint:errcheck // The test is over.

	go server.serve(implicit)

	return server
}

// smtpConn is one connection the fake server takes, which STARTTLS moves to TLS.
type smtpConn struct {
	conn   net.Conn
	reader *bufio.Reader
	writer io.Writer
	got    *session
}

func (c *smtpConn) reply(line string) {
	_, _ = io.WriteString(c.writer, line+"\r\n") //nolint:errcheck // The client tells what went wrong.
}

func (s *smtpServer) serve(implicit bool) {
	conn, err := s.listener.Accept()
	if err != nil {
		return
	}

	defer conn.Close() //nolint:errcheck // The test reads the session.

	client := &smtpConn{
		conn: conn, reader: bufio.NewReader(conn), writer: conn,
		got: &session{login: "", from: "", data: "", to: nil, encrypted: implicit},
	}
	defer func() { s.sessions <- client.got }()

	client.reply("220 fixture ESMTP")

	for {
		line, err := client.reader.ReadString('\n')
		if err != nil || !s.handle(client, strings.TrimSpace(line)) {
			return
		}
	}
}

// handle answers one command, and tells whether the session goes on.
func (s *smtpServer) handle(client *smtpConn, line string) bool {
	verb, rest, _ := strings.Cut(line, " ")

	switch strings.ToUpper(verb) {
	case "EHLO":
		if s.startTLS && !client.got.encrypted {
			client.reply("250-fixture\r\n250-STARTTLS")
		}

		client.reply("250 fixture")
	case "STARTTLS":
		client.reply("220 go ahead")

		encrypted := tls.Server(client.conn, s.tls)
		client.reader, client.writer, client.got.encrypted = bufio.NewReader(encrypted), encrypted, true
	case "AUTH":
		client.got.login = rest

		client.reply("235 accepted")
	case "MAIL":
		client.got.from = rest

		client.reply("250 ok")
	case "RCPT":
		if strings.Contains(rest, goneUser) {
			client.reply("550 no such user")

			break
		}

		client.got.to = append(client.got.to, rest)

		client.reply("250 ok")
	case "DATA":
		client.reply("354 go on")

		client.got.data = readData(client.reader)

		client.reply("250 queued")
	case "QUIT":
		if !s.hangsUp {
			client.reply("221 bye")
		}

		return false
	default:
		client.reply("502 unknown")
	}

	return true
}

func readData(reader *bufio.Reader) string {
	lines := []string{}

	for {
		line, err := reader.ReadString('\n')
		if err != nil || line == ".\r\n" {
			return strings.Join(lines, "")
		}

		lines = append(lines, line)
	}
}

func (s *smtpServer) email(security string, login bool) *Email {
	settings := config.Email{
		Credentials: config.Credentials{User: "", Password: "", PasswordFile: ""},
		Server:      s.listener.Addr().String(), Security: security, From: "netbrida <" + testUser + ">",
		To: []string{"ops@example.net", "Oncall <oncall@example.net>"},
	}
	if login {
		settings.Credentials.User = testUser
	}

	email := NewEmail(&settings, testPassword)
	email.roots = s.roots
	email.now = func() time.Time { return time.Date(2026, 1, 5, 10, 0, 0, 0, time.UTC) }

	return email
}

func TestEmailLogsInOverSTARTTLSAndSendsQuotedPrintable(t *testing.T) {
	t.Parallel()

	server := newSMTPServer(t, true, false)

	err := server.email("", true).Send(t.Context(), testMessage())
	if err != nil {
		t.Fatal(err)
	}

	got := <-server.sessions
	login, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(got.login, "PLAIN ")) //nolint:errcheck // Below.

	if !got.encrypted || string(login) != "\x00"+testUser+"\x00"+testPassword || got.from != "FROM:<"+testUser+">" ||
		len(got.to) != 2 || got.to[1] != "TO:<oncall@example.net>" {
		t.Fatalf("session = %+v, login %q", got, login)
	}

	for _, want := range []string{
		"From: \"netbrida\" <netbrida@example.net>\r\n", "To: <ops@example.net>, \"Oncall\" <oncall@example.net>\r\n",
		"Subject: =?utf-8?q?netbrida_gateway:_1_new_alert_=C3=B1?=\r\n", "Date: Mon, 05 Jan 2026 10:00:00 +0000\r\n",
		"@example.net>\r\nMIME-Version: 1.0\r\n", "Content-Transfer-Encoding: quoted-printable\r\n\r\n",
		"NEW alert <b> & caf=C3=A9",
	} {
		if !strings.Contains(got.data, want) {
			t.Errorf("mail lacks %q:\n%s", want, got.data)
		}
	}
}

func TestEmailRefusesAServerWithoutSTARTTLSBeforeLoggingIn(t *testing.T) {
	t.Parallel()

	server := newSMTPServer(t, false, false)

	err := server.email(config.SecurityStartTLS, true).Send(t.Context(), testMessage())
	if !errors.Is(err, errNoStartTLS) {
		t.Fatalf("Send = %v; want errNoStartTLS", err)
	}

	if got := <-server.sessions; got.login != "" || got.data != "" {
		t.Errorf("the password or the mail went in clear: %+v", got)
	}
}

func TestEmailSpeaksTLSFromTheStartAndRelaysWithoutLogin(t *testing.T) {
	t.Parallel()

	server := newSMTPServer(t, false, true)

	err := server.email(config.SecurityTLS, false).Send(t.Context(), testMessage())
	if err != nil {
		t.Fatal(err)
	}

	if got := <-server.sessions; !got.encrypted || got.login != "" || !strings.Contains(got.data, "Subject:") {
		t.Errorf("session = %+v", got)
	}

	plain := newSMTPServer(t, false, false)

	err = plain.email(config.SecurityNone, false).Send(t.Context(), testMessage())
	if got := <-plain.sessions; err != nil || got.encrypted || got.data == "" {
		t.Errorf("relay in clear = %v, %+v", err, got)
	}
}

func TestEmailGivesUpWhenItsContextEnds(t *testing.T) {
	t.Parallel()

	// A server that takes the connection and never greets.
	listener, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	defer listener.Close() //nolint:errcheck // The test is over.

	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr == nil {
			defer conn.Close() //nolint:errcheck // The test is over.

			_, _ = io.Copy(io.Discard, conn) //nolint:errcheck // Until the client gives up.
		}
	}()

	settings := config.Email{
		Credentials: config.Credentials{User: "", Password: "", PasswordFile: ""}, Server: listener.Addr().String(),
		Security: config.SecurityNone, From: testUser, To: []string{testUser},
	}
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)

	defer cancel()

	started := time.Now()

	err = NewEmail(&settings, "").Send(ctx, testMessage())
	if err == nil || time.Since(started) > 5*time.Second {
		t.Fatalf("Send = %v after %s", err, time.Since(started))
	}
}

// A server that takes the mail and closes without answering QUIT has it: an error would send it every cycle.
func TestEmailTakenIsSentAlthoughTheServerHangsUp(t *testing.T) {
	t.Parallel()

	server := newSMTPServer(t, true, false)
	server.hangsUp = true

	err := server.email("", true).Send(t.Context(), testMessage())
	if got := <-server.sessions; err != nil || got.data == "" {
		t.Fatalf("Send = %v, data %q", err, got.data)
	}
}

func TestEmailReachesTheOthersWhenARecipientIsGone(t *testing.T) {
	t.Parallel()

	server := newSMTPServer(t, true, false)
	email := server.email("", true)
	email.settings.To = []string{goneUser, "ops@example.net"}

	err := email.Send(t.Context(), testMessage())
	if got := <-server.sessions; err == nil || !errors.Is(err, ErrPartial) ||
		!strings.Contains(err.Error(), goneUser) ||
		got.data == "" ||
		strings.Contains(got.data, goneUser) {
		t.Fatalf("Send = %v, to %q, data %q", err, got.to, got.data)
	}

	// Without anyone left there is no mail to send.
	server = newSMTPServer(t, true, false)
	email = server.email("", true)
	email.settings.To = []string{goneUser}

	err = email.Send(t.Context(), testMessage())
	if got := <-server.sessions; err == nil || errors.Is(err, ErrPartial) || got.data != "" {
		t.Fatalf("Send to nobody = %v, data %q", err, got.data)
	}
}
