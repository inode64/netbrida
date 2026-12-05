package ftpclient_test

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"net"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/inode64/netbrida/internal/transport/ftpclient"
)

// server is a minimal passive-mode FTP server holding files in memory, like the one of a UPS card.
type server struct {
	files    map[string][]byte
	listener net.Listener
	data     net.Listener
	password string
	mu       sync.Mutex
}

func newServer(t *testing.T, password string) *server {
	t.Helper()

	var config net.ListenConfig

	listener, err := config.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	srv := &server{
		files:    map[string][]byte{"config.ini": []byte("[NetworkTCP/IP]\nSystemIP=192.0.2.10\n")},
		listener: listener, data: nil, password: password, mu: sync.Mutex{},
	}

	t.Cleanup(func() { listener.Close() }) //nolint:errcheck,gosec // Test cleanup.

	go srv.serve(t.Context())

	return srv
}

func (s *server) serve(ctx context.Context) {
	for {
		conn, err := s.listener.Accept()
		if err != nil {
			return
		}

		go s.session(ctx, conn)
	}
}

func (s *server) session(ctx context.Context, conn net.Conn) {
	defer conn.Close() //nolint:errcheck // Test server.

	reply := func(format string, args ...any) {
		_, _ = fmt.Fprintf(conn, format+"\r\n", args...) //nolint:errcheck // Test server.
	}

	reply("220 UPS card FTP")

	reader := bufio.NewReader(conn)

	for {
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}

		command, argument, _ := strings.Cut(strings.TrimRight(line, "\r\n"), " ")

		switch command {
		case "USER":
			reply("331 password")
		case "PASS":
			if argument != s.password {
				reply("530 login incorrect")

				continue
			}

			reply("230 logged in")
		case "TYPE":
			reply("200 binary")
		case "PASV":
			s.passive(ctx, reply)
		case "RETR", "STOR", "NLST":
			s.transfer(command, argument, reply)
		case "QUIT":
			reply("221 bye")

			return
		default:
			reply("502 not implemented")
		}
	}
}

func (s *server) passive(ctx context.Context, reply func(string, ...any)) {
	var config net.ListenConfig

	data, err := config.Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		reply("425 no data port")

		return
	}

	address, isTCP := data.Addr().(*net.TCPAddr)
	if !isTCP {
		reply("425 no data port")

		return
	}

	s.data = data
	port := address.Port
	reply("227 Entering Passive Mode (127,0,0,1,%d,%d)", port/256, port%256)
}

func (s *server) transfer(command, name string, reply func(string, ...any)) {
	conn, err := s.data.Accept()
	_ = s.data.Close() //nolint:errcheck // One connection per PASV.

	if err != nil {
		reply("425 no data connection")

		return
	}

	reply("150 opening data connection")

	s.mu.Lock()
	defer s.mu.Unlock()

	switch command {
	case "RETR":
		_, _ = conn.Write(s.files[name]) //nolint:errcheck // Test server.
	case "STOR":
		s.files[name], _ = io.ReadAll(conn) //nolint:errcheck // Test server.
	case "NLST":
		for _, file := range slices.Sorted(func(yield func(string) bool) {
			for file := range s.files {
				if !yield(file) {
					return
				}
			}
		}) {
			_, _ = fmt.Fprintf(conn, "%s\r\n", file) //nolint:errcheck // Test server.
		}
	}

	_ = conn.Close() //nolint:errcheck // Test server.

	reply("226 transfer complete")
}

func TestStoreRetrieveAndList(t *testing.T) {
	t.Parallel()

	srv := newServer(t, "apc-secret")

	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()

	client, err := ftpclient.Dial(ctx, srv.listener.Addr().String(), "apc", "apc-secret")
	if err != nil {
		t.Fatal(err)
	}

	err = client.Store("apc_hw05_aos_709.bin", bytes.NewReader([]byte("firmware image")))
	if err != nil {
		t.Fatal(err)
	}

	var config bytes.Buffer

	size, err := client.Retrieve("config.ini", &config)
	if err != nil || size != int64(config.Len()) || !strings.Contains(config.String(), "SystemIP") {
		t.Fatalf("Retrieve() = %d, %v; got %q", size, err, config.String())
	}

	names, err := client.List("")
	if err != nil || !slices.Equal(names, []string{"apc_hw05_aos_709.bin", "config.ini"}) {
		t.Fatalf("List() = %v, %v", names, err)
	}

	err = client.Close()
	if err != nil {
		t.Fatal(err)
	}

	srv.mu.Lock()
	defer srv.mu.Unlock()

	if string(srv.files["apc_hw05_aos_709.bin"]) != "firmware image" {
		t.Fatalf("stored %q", srv.files["apc_hw05_aos_709.bin"])
	}
}

func TestDialReportsRefusedLogin(t *testing.T) {
	t.Parallel()

	srv := newServer(t, "apc-secret")

	_, err := ftpclient.Dial(t.Context(), srv.listener.Addr().String(), "apc", "wrong")
	if err == nil || !strings.Contains(err.Error(), "login incorrect") {
		t.Fatalf("Dial() error = %v; want the refused login", err)
	}
}
