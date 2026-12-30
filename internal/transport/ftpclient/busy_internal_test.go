package ftpclient

import (
	"bufio"
	"context"
	"errors"
	"net"
	"net/textproto"
	"strings"
	"testing"
	"time"
)

const (
	busyGreeting  = "421 Service not available, closing control connection."
	readyGreeting = "220 UPS card FTP"
)

// greeting answers each connection with the next of greetings, and the last one from then on. It takes any login
// but the password "wrong", and sends each password it gets.
func greeting(t *testing.T, greetings ...string) (string, chan string) {
	t.Helper()

	listener, err := new(net.ListenConfig).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = listener.Close() }) //nolint:errcheck // Ends the server.

	passwords := make(chan string, 16)

	go func() {
		for number := 0; ; number++ {
			conn, acceptErr := listener.Accept()
			if acceptErr != nil {
				return
			}

			greet(conn, greetings[min(number, len(greetings)-1)], passwords)
		}
	}()

	return listener.Addr().String(), passwords
}

func greet(conn net.Conn, text string, passwords chan<- string) {
	defer conn.Close() //nolint:errcheck // Test server.

	reply := func(line string) { _, _ = conn.Write([]byte(line + "\r\n")) } //nolint:errcheck // Test server.
	reply(text)

	if text != readyGreeting {
		return
	}

	for lines := bufio.NewScanner(conn); lines.Scan(); {
		command, argument, _ := strings.Cut(lines.Text(), " ")

		switch command {
		case "USER":
			reply("331 password")
		case "PASS":
			passwords <- argument

			if argument == "wrong" {
				reply("530 login incorrect")
			} else {
				reply("230 logged in")
			}
		case "TYPE":
			reply("200 binary")
		case "QUIT":
			reply("221 bye")

			return
		default:
			reply("502 not implemented")
		}
	}
}

// The card of an APC UPS has one FTP session and greets with 421 until it lets go of the previous connection.
func TestDialWaitsForABusyCard(t *testing.T) {
	t.Parallel()

	for name, test := range map[string]struct {
		password  string
		greetings []string
		code      int
		waits     int
		logins    int
	}{
		"free again": {
			password: "right", greetings: []string{busyGreeting, busyGreeting, readyGreeting}, code: 0, waits: 2,
			logins: 1,
		},
		"always busy": {
			password: "right", greetings: []string{busyGreeting}, code: 421, waits: busyTries - 1, logins: 0,
		},
		"refused login": {
			password: "wrong", greetings: []string{readyGreeting}, code: 530, waits: 0, logins: 1,
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()

			address, passwords := greeting(t, test.greetings...)
			waits := 0

			client, err := dial(t.Context(), address, "apc", test.password, func(context.Context, time.Duration) error {
				waits++

				return nil
			})
			if err == nil {
				err = client.Close()
			}

			var refused *textproto.Error
			if errors.As(err, &refused) != (test.code != 0) || refused != nil && refused.Code != test.code {
				t.Errorf("dial() error = %v; want code %d", err, test.code)
			}

			if waits != test.waits || len(passwords) != test.logins {
				t.Errorf("%d waits and %d logins; want %d and %d", waits, len(passwords), test.waits, test.logins)
			}
		})
	}
}

func TestDialStopsWaitingWithTheContext(t *testing.T) {
	t.Parallel()

	address, _ := greeting(t, busyGreeting)
	waits := 0

	_, err := dial(t.Context(), address, "apc", "", func(context.Context, time.Duration) error {
		waits++

		return context.Canceled
	})
	if !errors.Is(err, context.Canceled) || !strings.Contains(err.Error(), "421") || waits != 1 {
		t.Errorf("dial() error = %v after %d waits; want the 421 and the end of the context after one", err, waits)
	}
}
