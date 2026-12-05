package telnet_test

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/inode64/netbrida/internal/transport/telnet"
)

// console accepts one connection on a random port, negotiates like a switch and answers a login.
func console(t *testing.T, eol string) (string, chan []byte) {
	t.Helper()

	var config net.ListenConfig

	listener, err := config.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { listener.Close() }) //nolint:errcheck,gosec // Test cleanup.

	received := make(chan []byte, 1)

	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}

		defer conn.Close() //nolint:errcheck // Test server.

		// IAC WILL ECHO, IAC DO TTYPE, then the user prompt.
		_, _ = conn.Write([]byte{255, 251, 1, 255, 253, 24}) //nolint:errcheck // Test server.
		_, _ = conn.Write([]byte("User:"))                   //nolint:errcheck // Test server.

		var all bytes.Buffer

		reader := bufio.NewReader(conn)

		for _, prompt := range []string{"Password:", "switch>"} {
			line, err := reader.ReadString(eol[len(eol)-1])
			all.WriteString(line) //nolint:errcheck // bytes.Buffer writes do not fail.

			if err != nil {
				break
			}

			_, _ = conn.Write([]byte(prompt)) //nolint:errcheck // Test server.
		}

		received <- all.Bytes()
	}()

	return listener.Addr().String(), received
}

func TestDialogAnswersNegotiationAndPrompts(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	steps, err := telnet.ParseDialog(";; comment\nUser:\tadmin\t5\nPassword:\t@KEY@\t5\n>\t-\t5\n",
		map[string]string{"KEY": "Secret1"})
	if err != nil {
		t.Fatal(err)
	}

	address, received := console(t, "\r\n")

	conn, err := telnet.DialAddress(ctx, address, "\r\n")
	if err != nil {
		t.Fatal(err)
	}

	var out bytes.Buffer

	err = telnet.Play(ctx, conn, steps, &out)
	if err != nil {
		t.Fatalf("Play() error = %v; output %q", err, out.String())
	}

	err = conn.Close()
	if err != nil {
		t.Fatal(err)
	}

	got := <-received
	if !bytes.Contains(got, []byte{255, 253, 1}) || !bytes.Contains(got, []byte{255, 252, 24}) {
		t.Fatalf("negotiation replies missing from %v", got)
	}

	if !bytes.Contains(got, []byte("admin\r\nSecret1\r\n")) || !strings.Contains(out.String(), "switch>") {
		t.Fatalf("server received %q and client printed %q", got, out.String())
	}
}

func TestParseDialogRejectsUnknownVariables(t *testing.T) {
	t.Parallel()

	_, err := telnet.ParseDialog("#\tntp @SERVER@\t5\n", nil)
	if !errors.Is(err, telnet.ErrSyntax) {
		t.Fatalf("ParseDialog() error = %v; want ErrSyntax", err)
	}

	if telnet.EOL("", "\n") != "\n" || telnet.EOL("crlf", "\n") != "\r\n" || telnet.EOL("cr", "\n") != "\r" {
		t.Fatal("EOL() does not map the configured names")
	}
}
