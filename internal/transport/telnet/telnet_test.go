package telnet_test

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/inode64/netbrida/internal/transport/telnet"
)

const (
	passwordPrompt = "Password:"
	testPassword   = "Secret1"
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

		for _, prompt := range []string{passwordPrompt, "switch>"} {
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
		map[string]string{"KEY": testPassword})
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

// scripted is a client on a console that play acts, over a pipe: inside a synctest bubble no pause takes time.
func scripted(t *testing.T, play func(conn net.Conn)) *telnet.Conn {
	t.Helper()

	client, server := net.Pipe()

	go func() {
		defer server.Close() //nolint:errcheck // Test server.

		play(server)
	}()

	return telnet.NewConn(client, "\r\n")
}

// say sends a text and reads the line the client answers.
func say(conn net.Conn, reader *bufio.Reader, text string) {
	_, _ = io.WriteString(conn, text) //nolint:errcheck // The test compares the transcript.
	_, _ = reader.ReadString('\n')    //nolint:errcheck // The test compares the transcript.
}

// The pause follows the last command too: its output may take longer than the closing pause.
func TestSessionPausesAfterTheLastCommand(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		const pause = 10 * time.Second

		console := scripted(t, func(conn net.Conn) {
			reader := bufio.NewReader(conn)
			say(conn, reader, "User:")
			say(conn, reader, passwordPrompt)
			say(conn, reader, "switch>")
			// As show running-config on a slow switch.
			time.Sleep(pause - time.Second)
			say(conn, reader, "slow output\r\nswitch>")
		})

		transcript, err := telnet.RunSession(t.Context(), console, &telnet.SessionOptions{
			User: "admin", Password: testPassword, EOL: "\r\n", Commands: []string{"show running-config"},
			LoginWait: time.Second, Pause: pause, Timeout: time.Minute,
		})
		if err != nil || !strings.Contains(transcript, "slow output") {
			t.Fatalf("RunSession() = %q, %v; want the output of the last command", transcript, err)
		}
	})
}

// A console that offers to echo in several segments gets its answer, and its prompt comes clean.
func TestNegotiationCutBetweenSegmentsIsAnswered(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		replies := make(chan []byte, 1)
		console := scripted(t, func(conn net.Conn) {
			for _, part := range []string{"\xff", "\xfb"} {
				_, _ = io.WriteString(conn, part) //nolint:errcheck // The test compares what came.
			}

			// The client answers before it reads on.
			go func() { _, _ = io.WriteString(conn, "\x01User:") }() //nolint:errcheck // The same.

			answer := make([]byte, 3)

			_, _ = io.ReadFull(conn, answer) //nolint:errcheck // The same.

			replies <- answer
		})

		if got := <-replies; !bytes.Equal(got, []byte{255, 253, 1}) {
			t.Errorf("the offer to echo is answered with %v; want IAC DO ECHO", got)
		}

		synctest.Wait()

		if text := console.Drain(); text != "User:" {
			t.Errorf("Drain() = %q; want the prompt alone", text)
		}

		err := console.Close()
		if err != nil {
			t.Error(err)
		}
	})
}

// A console that hangs up after the login never gets the command, which must not pass for run.
func TestSessionTellsAConsoleThatHungUpBeforeTheCommand(t *testing.T) {
	t.Parallel()

	synctest.Test(t, func(t *testing.T) {
		console := scripted(t, func(conn net.Conn) {
			reader := bufio.NewReader(conn)
			say(conn, reader, "User:")
			say(conn, reader, passwordPrompt)

			_, _ = io.WriteString(conn, "Too many sessions\r\n") //nolint:errcheck // The test compares the transcript.
		})

		transcript, err := telnet.RunSession(t.Context(), console, &telnet.SessionOptions{
			User: "admin", Password: testPassword, EOL: "\r\n", Commands: []string{"reboot"},
			LoginWait: time.Second, Pause: time.Second, Timeout: time.Minute,
		})
		if !errors.Is(err, telnet.ErrClosed) || !strings.Contains(transcript, "Too many sessions") {
			t.Fatalf("RunSession() = %q, %v; want ErrClosed with what the console said", transcript, err)
		}
	})
}
