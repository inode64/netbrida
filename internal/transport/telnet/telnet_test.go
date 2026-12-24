package telnet_test

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"regexp"
	"strings"
	"testing"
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

// slowConsole accepts one connection, takes the user, the password and one command, and answers the command
// after delay, as show running-config does on a slow switch.
func slowConsole(t *testing.T, delay time.Duration) string {
	t.Helper()

	var config net.ListenConfig

	listener, err := config.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { listener.Close() }) //nolint:errcheck,gosec // Test cleanup.

	go func() {
		conn, err := listener.Accept()
		if err != nil {
			return
		}

		defer conn.Close() //nolint:errcheck // Test server.

		_, _ = conn.Write([]byte("User:")) //nolint:errcheck // Test server.

		reader := bufio.NewReader(conn)

		for _, answer := range []string{passwordPrompt, "switch>", ""} {
			_, err = reader.ReadString('\n')
			if err != nil {
				return
			}

			if answer == "" {
				time.Sleep(delay)

				answer = "slow output\r\nswitch>"
			}

			_, _ = conn.Write([]byte(answer)) //nolint:errcheck // Test server.
		}

		_, _ = reader.ReadString('\n') //nolint:errcheck // Wait for the client to leave.
	}()

	return listener.Addr().String()
}

// The pause follows the last command too: its output may take longer than the closing pause.
func TestSessionPausesAfterTheLastCommand(t *testing.T) {
	t.Parallel()

	const pause = 3 * time.Second

	address := slowConsole(t, pause-500*time.Millisecond)

	transcript, err := telnet.SessionAddress(t.Context(), address, &telnet.SessionOptions{
		User: "admin", Password: testPassword, EOL: "\r\n", Commands: []string{"show running-config"},
		LoginWait: 10 * time.Millisecond, Pause: pause, Timeout: 30 * time.Second,
	})
	if err != nil || !strings.Contains(transcript, "slow output") {
		t.Fatalf("Session() = %q, %v; want the output of the last command", transcript, err)
	}
}

// scripted accepts one connection and leaves it to play, then closes it.
func scripted(t *testing.T, play func(conn net.Conn)) string {
	t.Helper()

	var config net.ListenConfig

	listener, err := config.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { listener.Close() }) //nolint:errcheck,gosec // Test cleanup.

	go func() {
		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			return
		}

		defer conn.Close() //nolint:errcheck // Test server.

		play(conn)
	}()

	return listener.Addr().String()
}

// A console that offers to echo in two segments gets its answer, and its prompt comes clean.
func TestNegotiationCutBetweenSegmentsIsAnswered(t *testing.T) {
	t.Parallel()

	replies := make(chan []byte, 1)
	address := scripted(t, func(conn net.Conn) {
		for _, part := range []string{"\xff", "\xfb", "\x01User:"} {
			_, _ = io.WriteString(conn, part) //nolint:errcheck // Test server.

			time.Sleep(50 * time.Millisecond)
		}

		answer := make([]byte, 3)

		_, _ = io.ReadFull(conn, answer) //nolint:errcheck // The test compares what came.

		replies <- answer
	})

	conn, err := telnet.DialAddress(t.Context(), address, "\r\n")
	if err != nil {
		t.Fatal(err)
	}

	text, err := conn.Expect(t.Context(), regexp.MustCompile(`User:`), 5*time.Second)
	if err != nil || text != "User:" {
		t.Errorf("Expect() = %q, %v; want the prompt alone", text, err)
	}

	if got := <-replies; !bytes.Equal(got, []byte{255, 253, 1}) {
		t.Errorf("the offer to echo is answered with %v; want IAC DO ECHO", got)
	}

	err = conn.Close()
	if err != nil {
		t.Error(err)
	}
}

// A console that hangs up after the login never gets the command, which must not pass for run.
func TestSessionTellsAConsoleThatHungUpBeforeTheCommand(t *testing.T) {
	t.Parallel()

	address := scripted(t, func(conn net.Conn) {
		reader := bufio.NewReader(conn)

		for _, prompt := range []string{"User:", passwordPrompt} {
			_, _ = io.WriteString(conn, prompt) //nolint:errcheck // Test server.
			_, _ = reader.ReadString('\n')      //nolint:errcheck // Test server.
		}

		_, _ = io.WriteString(conn, "Too many sessions\r\n") //nolint:errcheck // Test server.
	})

	transcript, err := telnet.SessionAddress(t.Context(), address, &telnet.SessionOptions{
		User: "admin", Password: testPassword, EOL: "\r\n", Commands: []string{"reboot"},
		LoginWait: 300 * time.Millisecond, Pause: 10 * time.Millisecond, Timeout: 30 * time.Second,
	})
	if !errors.Is(err, telnet.ErrClosed) || !strings.Contains(transcript, "Too many sessions") {
		t.Fatalf("Session() = %q, %v; want ErrClosed with what the console said", transcript, err)
	}
}
