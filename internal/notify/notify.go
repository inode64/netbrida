// Package notify delivers the messages of the monitor: to a Slack incoming webhook and by mail.
package notify

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/http"
	"net/mail"
	"net/smtp"
	"net/url"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/config"
)

// sendTimeout bounds one delivery, so a server that does not answer does not hold the next run.
const sendTimeout = 30 * time.Second

// ErrPartial reports a mail the server took for some recipients and refused for others: sending it again would
// repeat it to those who have it.
var ErrPartial = errors.New("not every recipient was accepted")

// Errors of a delivery.
var (
	errRefused    = errors.New("refused")
	errWebhook    = errors.New("invalid webhook URL")
	errNoStartTLS = errors.New("the server offers no STARTTLS")
)

// Message is one notification: a subject line and a plain text body.
type Message struct {
	Subject string
	Body    string
}

// Slack posts messages to an incoming webhook.
type Slack struct {
	client  *http.Client
	webhook string
}

// NewSlack posts to webhook, whose URL carries its token: errors never quote it.
func NewSlack(webhook string) *Slack {
	client := new(http.Client)
	client.Timeout = sendTimeout

	return &Slack{client: client, webhook: webhook}
}

// Name names the channel in the history and the log.
func (*Slack) Name() string { return "slack" }

// Send posts the subject in bold and the body as a code block, which keeps the columns of a table.
func (s *Slack) Send(ctx context.Context, message *Message) error {
	text := "*" + slackEscape(message.Subject) + "*\n```\n" + slackEscape(message.Body) + "\n```"

	payload, err := json.Marshal(map[string]string{"text": text})
	if err != nil {
		return fmt.Errorf("encode: %w", err)
	}

	request, err := http.NewRequestWithContext(ctx, http.MethodPost, s.webhook, bytes.NewReader(payload))
	if err != nil {
		// The error of url.Parse quotes the URL, token included.
		return errWebhook
	}

	request.Header.Set("Content-Type", "application/json")

	response, err := s.client.Do(request)
	if err != nil {
		if failed, isURL := errors.AsType[*url.Error](err); isURL {
			// The URL of the error is the webhook, token included.
			err = failed.Err
		}

		return fmt.Errorf("post: %w", err)
	}

	defer response.Body.Close() //nolint:errcheck // Read only.

	const mostReply = 512

	reply, _ := io.ReadAll(io.LimitReader(response.Body, mostReply)) //nolint:errcheck // Only for the error.
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("%w: %s: %s", errRefused, response.Status, strings.TrimSpace(string(reply)))
	}

	return nil
}

// slackEscape escapes the three characters Slack reads as markup.
func slackEscape(text string) string {
	return strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;").Replace(text)
}

// Email sends messages through an SMTP server.
type Email struct {
	// roots verify the certificate of the server; nil uses the system trust store.
	roots    *x509.CertPool
	dialer   *net.Dialer
	now      func() time.Time
	password string
	settings config.Email
}

// NewEmail sends through the server of settings, logging in with password when it has a user.
func NewEmail(settings *config.Email, password string) *Email {
	dialer := new(net.Dialer)
	dialer.Timeout = sendTimeout

	return &Email{roots: nil, dialer: dialer, now: time.Now, settings: *settings, password: password}
}

// Name names the channel in the history and the log.
func (*Email) Name() string { return "email" }

// Send delivers the message to every recipient the server accepts, encrypted unless the configuration says none.
// The error is ErrPartial when it refused some.
func (e *Email) Send(ctx context.Context, message *Message) error {
	ctx, cancel := context.WithTimeout(ctx, sendTimeout)
	defer cancel()

	client, err := e.connect(ctx)
	if err != nil {
		return err
	}

	defer client.Close() //nolint:errcheck // Quit reports what matters.

	return e.deliver(client, message)
}

// connect opens the session, encrypted as the configuration says, and logs in. The connection closes when
// ctx ends, which net/smtp does not follow on its own.
func (e *Email) connect(ctx context.Context) (*smtp.Client, error) {
	host, _, _ := net.SplitHostPort(e.settings.Server) //nolint:errcheck // The configuration checked it.

	conn, err := e.dialer.DialContext(ctx, "tcp", e.settings.Server)
	if err != nil {
		return nil, fmt.Errorf("connect: %w", err)
	}

	// The cancel of Send runs it in any case, after the client closed the connection: closing again does
	// nothing.
	context.AfterFunc(ctx, func() { _ = conn.Close() }) //nolint:errcheck // Only to unblock a reply.

	if deadline, ok := ctx.Deadline(); ok {
		_ = conn.SetDeadline(deadline) //nolint:errcheck // AfterFunc closes it anyway.
	}

	if e.settings.Security == config.SecurityTLS {
		conn = tls.Client(conn, e.tlsConfig(host))
	}

	client, err := smtp.NewClient(conn, host)
	if err != nil {
		_ = conn.Close() //nolint:errcheck // The greeting error is the one to report.

		return nil, fmt.Errorf("greeting: %w", err)
	}

	err = e.secure(client, host)
	if err != nil {
		_ = client.Close() //nolint:errcheck // The error before is the one to report.

		return nil, err
	}

	return client, nil
}

// secure starts TLS when asked and logs in, which smtp.PlainAuth refuses over a connection in clear.
func (e *Email) secure(client *smtp.Client, host string) error {
	if e.settings.Security == "" || e.settings.Security == config.SecurityStartTLS {
		offered, _ := client.Extension("STARTTLS")
		if !offered {
			return errNoStartTLS
		}

		err := client.StartTLS(e.tlsConfig(host))
		if err != nil {
			return fmt.Errorf("starttls: %w", err)
		}
	}

	if e.settings.Credentials.User == "" {
		return nil
	}

	err := client.Auth(smtp.PlainAuth("", e.settings.Credentials.User, e.password, host))
	if err != nil {
		return fmt.Errorf("login: %w", err)
	}

	return nil
}

func (e *Email) tlsConfig(host string) *tls.Config {
	settings := new(tls.Config)
	settings.MinVersion = tls.VersionTLS12
	settings.ServerName = host
	settings.RootCAs = e.roots

	return settings
}

func (e *Email) deliver(client *smtp.Client, message *Message) error {
	from, err := mail.ParseAddress(e.settings.From)
	if err != nil {
		return fmt.Errorf("from: %w", err)
	}

	err = client.Mail(from.Address)
	if err != nil {
		return fmt.Errorf("sender: %w", err)
	}

	recipients := make([]string, 0, len(e.settings.To))

	// An address that no longer exists must not leave the others without the mail.
	var refused error

	for _, text := range e.settings.To {
		recipient, parseErr := mail.ParseAddress(text)
		if parseErr != nil {
			return fmt.Errorf("to: %w", parseErr)
		}

		err = client.Rcpt(recipient.Address)
		if err != nil {
			refused = errors.Join(refused, fmt.Errorf("recipient %s: %w", recipient.Address, err))

			continue
		}

		recipients = append(recipients, recipient.String())
	}

	if len(recipients) == 0 {
		return refused
	}

	writer, err := client.Data()
	if err != nil {
		return fmt.Errorf("data: %w", err)
	}

	_, err = writer.Write(e.compose(from, recipients, message))
	if err == nil {
		err = writer.Close()
	}

	if err != nil {
		return fmt.Errorf("data: %w", err)
	}

	// The server has the mail: one that hangs up without answering must not get it again.
	_ = client.Quit() //nolint:errcheck // See above.

	if refused != nil {
		return fmt.Errorf("%w: %w", ErrPartial, refused)
	}

	return nil
}

// compose writes the mail: UTF-8 text in quoted-printable, which keeps every line short and 7-bit clean for
// relays without 8BITMIME.
func (e *Email) compose(from *mail.Address, recipients []string, message *Message) []byte {
	var body bytes.Buffer

	encoder := quotedprintable.NewWriter(&body)
	_, _ = encoder.Write([]byte(strings.ReplaceAll(message.Body, "\n", "\r\n"))) //nolint:errcheck // A buffer.
	_ = encoder.Close()                                                          //nolint:errcheck // A buffer.

	_, domain, _ := strings.Cut(from.Address, "@")
	headers := []string{
		"From: " + from.String(),
		"To: " + strings.Join(recipients, ", "),
		"Subject: " + mime.QEncoding.Encode("utf-8", message.Subject),
		"Date: " + e.now().Format(time.RFC1123Z),
		"Message-ID: <" + rand.Text() + "@" + domain + ">",
		"MIME-Version: 1.0",
		"Content-Type: text/plain; charset=utf-8",
		"Content-Transfer-Encoding: quoted-printable",
	}

	return append([]byte(strings.Join(headers, "\r\n")+"\r\n\r\n"), body.Bytes()...)
}
