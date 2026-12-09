// Package sipclient asks a SIP device whether it answers, with an OPTIONS request over UDP (RFC 3261). Any final
// response, even a refusal, comes from a running SIP stack, and phones name their maker, model and firmware in
// it. It needs no account, no login and no privileges.
package sipclient

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"os"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/inode64/netbrida/internal/hostlookup"
)

// Port is the port SIP devices listen on.
const Port = "5060"

// PortOr is port, or Port when port is 0: a device that sets none listens on the usual one.
func PortOr(port int) string {
	if port == 0 {
		return Port
	}

	return strconv.Itoa(port)
}

const (
	// answerWait is how long Options waits for a final response.
	answerWait = 4 * time.Second
	// firstResend and mostResend are T1 and T2 of RFC 3261: over UDP a request is sent again after T1,
	// and after twice the previous wait each time, up to T2.
	firstResend = 500 * time.Millisecond
	mostResend  = 4 * time.Second
	// readLimit is the largest UDP datagram.
	readLimit = 65535
	// randomBytes is the size of the random part of the branch, the tag and the Call-ID.
	randomBytes = 8
	// finalStatus is the lowest status of a final response; lower ones only say the request arrived.
	finalStatus = 200
	// statusDigits is the length of a status code.
	statusDigits = 3
)

var (
	// ErrNoAnswer reports a device that sent no final response in time.
	ErrNoAnswer = errors.New("no SIP answer")
	// errMessage reports a datagram that is not a SIP response.
	errMessage = errors.New("not a SIP response")
)

// Answer is the final response of a device to OPTIONS.
type Answer struct {
	// Headers holds each header by its full name in lowercase, with compact forms expanded and repeated
	// headers joined by commas.
	Headers map[string]string
	// Reason is the reason phrase that follows the status code.
	Reason string
	// Local is the address and port the request left from, the one the device answered to.
	Local string
	// Took runs from the first request to the answer; Sent counts the requests, retransmissions included.
	Took   time.Duration
	Status int
	Sent   int
}

// Agent is the User-Agent of the answer, or else its Server: phones name their maker, model and firmware in
// one of them.
func (a *Answer) Agent() string {
	if agent := a.Headers["user-agent"]; agent != "" {
		return agent
	}

	return a.Headers["server"]
}

// compactNames expands the compact header names of RFC 3261 that an answer to OPTIONS may use.
func compactNames() map[string]string {
	return map[string]string{
		"i": "call-id", "m": "contact", "k": "supported", "v": "via", "f": "from", "t": "to", "l": "content-length",
		"c": "content-type",
	}
}

// Options sends OPTIONS to host on port over UDP, again as RFC 3261 retransmits, until a final response comes,
// up to four seconds or the end of ctx.
func Options(ctx context.Context, host, port string) (*Answer, error) {
	conn, err := hostlookup.Dial(ctx, new(net.Dialer), "udp", net.JoinHostPort(host, port))
	if err != nil {
		return nil, fmt.Errorf("SIP to %s: %w", host, err)
	}

	defer conn.Close() //nolint:errcheck // Nothing was written that a close could lose.

	callID, request, err := build(host, conn.LocalAddr().String())
	if err != nil {
		return nil, err
	}

	answer, err := exchange(ctx, conn, request, callID)
	if err != nil {
		return nil, fmt.Errorf("SIP OPTIONS to %s port %s: %w", host, port, err)
	}

	answer.Local = conn.LocalAddr().String()

	return answer, nil
}

// build writes the OPTIONS request to host from local, and returns its Call-ID with it.
func build(host, local string) (string, []byte, error) {
	// The branch, the tag and the Call-ID.
	var random [3]string

	for index := range random {
		value, err := randomHex()
		if err != nil {
			return "", nil, err
		}

		random[index] = value
	}

	branch, tag, callID := random[0], random[1], random[2]

	localHost, _, err := net.SplitHostPort(local)
	if err != nil {
		return "", nil, fmt.Errorf("local address %s: %w", local, err)
	}

	target := uriHost(host)
	request := strings.Join([]string{
		"OPTIONS sip:" + target + " SIP/2.0",
		"Via: SIP/2.0/UDP " + local + ";branch=z9hG4bK" + branch + ";rport",
		"Max-Forwards: 70",
		"From: <sip:netbrida@" + uriHost(localHost) + ">;tag=" + tag,
		"To: <sip:" + target + ">",
		"Call-ID: " + callID,
		"CSeq: 1 OPTIONS",
		"Contact: <sip:netbrida@" + local + ">",
		"Accept: application/sdp",
		"User-Agent: netbrida",
		"Content-Length: 0",
		"", "",
	}, "\r\n")

	return callID, []byte(request), nil
}

func randomHex() (string, error) {
	value := make([]byte, randomBytes)

	_, err := rand.Read(value)
	if err != nil {
		return "", fmt.Errorf("random SIP identifier: %w", err)
	}

	return hex.EncodeToString(value), nil
}

// uriHost writes host as a SIP URI takes it, with an IPv6 address in brackets.
func uriHost(host string) string {
	if strings.Contains(host, ":") {
		return "[" + host + "]"
	}

	return host
}

// exchange sends request until the answer to callID comes, waiting longer before each retransmission.
func exchange(ctx context.Context, conn net.Conn, request []byte, callID string) (*Answer, error) {
	start := time.Now()

	end := start.Add(answerWait)
	if deadline, ok := ctx.Deadline(); ok && deadline.Before(end) {
		end = deadline
	}

	// A read waits until the next retransmission, so an ended context only has to cut the read short.
	stop := context.AfterFunc(ctx, func() {
		_ = conn.SetReadDeadline(start) //nolint:errcheck // A closed socket ends the read anyway.
	})
	defer stop()

	buffer := make([]byte, readLimit)
	resend := firstResend
	sent := 0

	for {
		_, err := conn.Write(request)
		if err != nil {
			return nil, fmt.Errorf("send: %w", err)
		}

		sent++

		next := time.Now().Add(resend)
		if next.After(end) {
			next = end
		}

		resend = min(2*resend, mostResend) //nolint:mnd // RFC 3261 doubles the wait.

		answer, err := receive(conn, buffer, callID, next)

		switch {
		case err == nil:
			answer.Took, answer.Sent = time.Since(start), sent

			return answer, nil
		case ctx.Err() != nil:
			return nil, fmt.Errorf("%w: %w", ErrNoAnswer, ctx.Err())
		case !errors.Is(err, os.ErrDeadlineExceeded):
			return nil, err
		case !time.Now().Before(end):
			took := time.Since(start).Round(time.Millisecond)

			return nil, fmt.Errorf("%w in %s, %d requests", ErrNoAnswer, took, sent)
		}
	}
}

// receive reads datagrams until deadline and returns the final response to callID, skipping provisional
// responses and anything else.
func receive(conn net.Conn, buffer []byte, callID string, deadline time.Time) (*Answer, error) {
	err := conn.SetReadDeadline(deadline)
	if err != nil {
		return nil, fmt.Errorf("receive: %w", err)
	}

	for {
		size, err := conn.Read(buffer)
		if err != nil {
			// A connected UDP socket reports here the ICMP port unreachable of a host without SIP.
			return nil, fmt.Errorf("receive: %w", err)
		}

		answer, err := parse(buffer[:size])
		if err != nil || answer.Status < finalStatus || answer.Headers["call-id"] != callID ||
			!slices.Equal(strings.Fields(answer.Headers["cseq"]), []string{"1", "OPTIONS"}) {
			continue
		}

		return answer, nil
	}
}

// parse reads the status line and the headers of a SIP response; the body is left out.
func parse(data []byte) (*Answer, error) {
	head, _, _ := bytes.Cut(data, []byte("\r\n\r\n"))
	lines := strings.Split(strings.ReplaceAll(string(head), "\r\n", "\n"), "\n")

	version, rest, _ := strings.Cut(lines[0], " ")
	code, reason, _ := strings.Cut(rest, " ")

	status, err := strconv.Atoi(code)
	if version != "SIP/2.0" || err != nil || len(code) != statusDigits {
		return nil, fmt.Errorf("%w: %q", errMessage, lines[0])
	}

	answer := &Answer{Headers: map[string]string{}, Reason: reason, Local: "", Took: 0, Status: status, Sent: 0}
	last := ""

	for _, line := range lines[1:] {
		// A line that starts with white space continues the previous header.
		if strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
			if last != "" {
				answer.Headers[last] += " " + strings.TrimSpace(line)
			}

			continue
		}

		name, value, found := strings.Cut(line, ":")
		if !found {
			continue
		}

		name = strings.ToLower(strings.TrimSpace(name))
		if full, compact := compactNames()[name]; compact {
			name = full
		}

		value = strings.TrimSpace(value)
		if previous, seen := answer.Headers[name]; seen {
			value = previous + ", " + value
		}

		answer.Headers[name], last = value, name
	}

	return answer, nil
}
