package sipclient

import (
	"context"
	"errors"
	"net"
	"regexp"
	"strings"
	"testing"
	"time"
)

var callIDLine = regexp.MustCompile(`(?m)^Call-ID: (\S+)\r$`)

// serve answers on a local UDP port: reply gets each request in turn, counting from 1, and returns the
// datagrams to send back, where CALLID stands for the Call-ID of the request. It returns the port and the
// requests it received.
func serve(t *testing.T, reply func(request string, number int) []string) (string, chan string) {
	t.Helper()

	conn, err := new(net.ListenConfig).ListenPacket(t.Context(), "udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = conn.Close() }) //nolint:errcheck // Ends the server.

	requests := make(chan string, 16)

	go func() {
		buffer := make([]byte, readLimit)

		for number := 1; ; number++ {
			size, from, readErr := conn.ReadFrom(buffer)
			if readErr != nil {
				return
			}

			request := string(buffer[:size])
			requests <- request

			callID := ""
			if match := callIDLine.FindStringSubmatch(request); match != nil {
				callID = match[1]
			}

			for _, datagram := range reply(request, number) {
				answer := []byte(strings.ReplaceAll(datagram, "CALLID", callID))
				_, _ = conn.WriteTo(answer, from) //nolint:errcheck // A failed write is an answer the client misses.
			}
		}
	}()

	_, port, err := net.SplitHostPort(conn.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}

	return port, requests
}

const okAnswer = "SIP/2.0 200 OK\r\nVia: SIP/2.0/UDP 127.0.0.1\r\ni: CALLID\r\nCSeq: 1 OPTIONS\r\n" +
	"User-Agent: Yealink SIP-T42U 108.86.0.70\r\nAllow: INVITE, ACK\r\nallow: OPTIONS\r\n" +
	"k: replaces,\r\n timer\r\nContent-Length: 0\r\n\r\n"

func TestOptionsAnswer(t *testing.T) {
	t.Parallel()

	port, requests := serve(t, func(string, int) []string { return []string{okAnswer} })

	answer, err := Options(t.Context(), "127.0.0.1", port, "")
	if err != nil {
		t.Fatal(err)
	}

	if answer.Status != 200 || answer.Reason != "OK" || answer.Sent != 1 || answer.Local == "" {
		t.Errorf("answer %d %q, sent %d, from %q", answer.Status, answer.Reason, answer.Sent, answer.Local)
	}

	for name, want := range map[string]string{
		"agent": "Yealink SIP-T42U 108.86.0.70", "allow": "INVITE, ACK, OPTIONS", "supported": "replaces, timer",
	} {
		got := answer.Headers[name]
		if name == "agent" {
			got = answer.Agent()
		}

		if got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}

	request := <-requests
	for _, want := range []string{
		"OPTIONS sip:127.0.0.1 SIP/2.0\r\n", "Via: SIP/2.0/UDP " + answer.Local + ";branch=z9hG4bK",
		";rport\r\n", "\r\nCSeq: 1 OPTIONS\r\n", "\r\nContact: <sip:netbrida@" + answer.Local + ">\r\n",
		"\r\nContent-Length: 0\r\n\r\n",
	} {
		if !strings.Contains(request, want) {
			t.Errorf("request lacks %q:\n%s", want, request)
		}
	}
}

func TestOptionsAsksForTheUser(t *testing.T) {
	t.Parallel()

	port, requests := serve(t, func(string, int) []string { return []string{okAnswer} })

	_, err := Options(t.Context(), "127.0.0.1", port, "100")
	if err != nil {
		t.Fatal(err)
	}

	request := <-requests
	for _, want := range []string{"OPTIONS sip:100@127.0.0.1 SIP/2.0\r\n", "\r\nTo: <sip:100@127.0.0.1>\r\n"} {
		if !strings.Contains(request, want) {
			t.Errorf("request lacks %q:\n%s", want, request)
		}
	}
}

// A lost request is sent again after T1, with the same Call-ID.
func TestOptionsRetransmits(t *testing.T) {
	t.Parallel()

	port, requests := serve(t, func(_ string, number int) []string {
		if number == 1 {
			return nil
		}

		return []string{okAnswer}
	})

	answer, err := Options(t.Context(), "127.0.0.1", port, "")
	if err != nil {
		t.Fatal(err)
	}

	if answer.Sent != 2 || answer.Took < firstResend {
		t.Errorf("sent %d in %s, want 2 after %s", answer.Sent, answer.Took, firstResend)
	}

	first, second := <-requests, <-requests
	if callIDLine.FindString(first) != callIDLine.FindString(second) {
		t.Errorf("the retransmission changed the Call-ID:\n%s\n%s", first, second)
	}
}

// Datagrams that are not the final answer to the request are skipped; a refusal still answers, here with
// the agent in Server.
func TestOptionsSkips(t *testing.T) {
	t.Parallel()

	port, _ := serve(t, func(string, int) []string {
		return []string{
			"garbage",
			"SIP/2.0 200 OK\r\nCall-ID: another\r\nCSeq: 1 OPTIONS\r\n\r\n",
			"SIP/2.0 200 OK\r\nCall-ID: CALLID\r\nCSeq: 2 OPTIONS\r\n\r\n",
			"SIP/2.0 100 Trying\r\nCall-ID: CALLID\r\nCSeq: 1 OPTIONS\r\n\r\n",
			"SIP/2.0 404 Not Found\r\nCall-ID: CALLID\r\nCSeq: 1 OPTIONS\r\n" +
				"Server: Panasonic-KX-HDV230NE/08.101 (00005e005301)\r\n\r\n",
		}
	})

	answer, err := Options(t.Context(), "127.0.0.1", port, "")
	if err != nil {
		t.Fatal(err)
	}

	if answer.Status != 404 || answer.Reason != "Not Found" ||
		answer.Agent() != "Panasonic-KX-HDV230NE/08.101 (00005e005301)" {
		t.Errorf("answer %d %q from %q", answer.Status, answer.Reason, answer.Agent())
	}
}

func TestOptionsNoAnswer(t *testing.T) {
	t.Parallel()

	port, _ := serve(t, func(string, int) []string { return nil })

	ctx, cancel := context.WithTimeout(t.Context(), 300*time.Millisecond)
	defer cancel()

	start := time.Now()

	_, err := Options(ctx, "127.0.0.1", port, "")
	if !errors.Is(err, ErrNoAnswer) {
		t.Fatalf("err = %v, want %v", err, ErrNoAnswer)
	}

	if took := time.Since(start); took > time.Second {
		t.Errorf("gave up after %s, past the end of the context", took)
	}
}

func TestParseRefuses(t *testing.T) {
	t.Parallel()

	for _, message := range []string{
		"", "OPTIONS sip:192.0.2.1 SIP/2.0\r\n\r\n", "SIP/2.0 2000 OK\r\n\r\n", "SIP/2.0 OK\r\n\r\n",
		"HTTP/1.1 200 OK\r\n\r\n",
	} {
		_, err := parse([]byte(message))
		if !errors.Is(err, errMessage) {
			t.Errorf("parse(%q) = %v, want %v", message, err, errMessage)
		}
	}
}

func TestURIHost(t *testing.T) {
	t.Parallel()

	for host, want := range map[string]string{
		"192.0.2.1": "192.0.2.1", "2001:db8::1": "[2001:db8::1]", "phone.example.net": "phone.example.net",
	} {
		if got := uriHost(host); got != want {
			t.Errorf("uriHost(%q) = %q, want %q", host, got, want)
		}
	}
}

func TestPortOr(t *testing.T) {
	t.Parallel()

	if port := PortOr(0); port != Port {
		t.Errorf("PortOr(0) = %q; want %q", port, Port)
	}

	if port := PortOr(5066); port != "5066" {
		t.Errorf("PortOr(5066) = %q; want 5066", port)
	}
}
